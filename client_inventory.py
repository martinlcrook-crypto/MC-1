from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import datetime, timezone
import fnmatch
import io
import ipaddress
import re
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import quote
from zoneinfo import ZoneInfo

import requests

from nac_rejects import _mist_search_get, format_mac, mist_device_uuid_from_mac, normalize_mac
from traffic_stats import MistRateLimitError


DURATION_MAP = {
    "1h": "1h",
    "24h": "1d",
    "1d": "1d",
    "7d": "7d",
    "30d": "30d",
}


def _split_patterns(raw: Optional[str]) -> List[str]:
    if not raw:
        return []
    parts = re.split(r"[,;\n]+", str(raw))
    return [p.strip() for p in parts if p.strip()]


def _first_nonempty(*vals: Any) -> str:
    for v in vals:
        if isinstance(v, list):
            for item in v:
                s = str(item or "").strip()
                if s:
                    return s
        else:
            s = str(v or "").strip()
            if s:
                return s
    return ""


def _all_nonempty_strs(*vals: Any) -> List[str]:
    out: List[str] = []
    seen: Set[str] = set()
    for v in vals:
        items = v if isinstance(v, list) else [v]
        for item in items:
            s = str(item or "").strip()
            if s and s.lower() not in seen:
                seen.add(s.lower())
                out.append(s)
    return out


def _parse_int(val: Any) -> Optional[int]:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, (int, float)):
        return int(round(val))
    try:
        s = str(val).strip()
        return int(float(s)) if s else None
    except (TypeError, ValueError):
        return None


def match_vlan(vlan_vals: List[int], raw_filter: str) -> bool:
    """
    Match VLAN numbers against comma-separated rules supporting:
      - Exact: 1105
      - Wildcards: 11* (starts with 11), 11?? (4 digits starting with 11), *05
      - Ranges: 1100-1199
    """
    patterns = _split_patterns(raw_filter)
    if not patterns:
        return True
    if not vlan_vals:
        return False

    for v in vlan_vals:
        v_str = str(v)
        for pat in patterns:
            p = pat.strip()
            if not p:
                continue
            # Numeric range e.g. 1100-1199
            m_rng = re.match(r"^(\d+)\s*-\s*(\d+)$", p)
            if m_rng:
                lo, hi = int(m_rng.group(1)), int(m_rng.group(2))
                if lo <= v <= hi:
                    return True
                continue
            if "*" in p or "?" in p:
                if fnmatch.fnmatchcase(v_str, p):
                    return True
            else:
                if v_str == p:
                    return True
    return False


def match_subnet(ip_vals: List[str], raw_filter: str) -> bool:
    """
    Match IPv4/IPv6 addresses against comma-separated rules supporting:
      - CIDR subnets: 10.120.0.0/16, 10.120.14.0/24
      - Wildcard globs: 10.120.*, 10.120.1?.*
      - Prefix ending in dot: 10.120.
      - Exact IP: 10.120.14.55
    """
    patterns = _split_patterns(raw_filter)
    if not patterns:
        return True
    if not ip_vals:
        return False

    parsed_ips = []
    for ip_s in ip_vals:
        try:
            parsed_ips.append((ip_s, ipaddress.ip_address(ip_s)))
        except ValueError:
            parsed_ips.append((ip_s, None))

    for pat in patterns:
        p = pat.strip().lower()
        if not p:
            continue
        if "/" in p:
            try:
                net = ipaddress.ip_network(p, strict=False)
                for _, ip_obj in parsed_ips:
                    if ip_obj is not None and ip_obj.version == net.version and ip_obj in net:
                        return True
                continue
            except ValueError:
                pass
        if "*" in p or "?" in p:
            for ip_s, _ in parsed_ips:
                if fnmatch.fnmatchcase(ip_s.lower(), p):
                    return True
        elif p.endswith("."):
            for ip_s, _ in parsed_ips:
                if ip_s.lower().startswith(p):
                    return True
        else:
            for ip_s, _ in parsed_ips:
                if ip_s.lower() == p or ip_s.lower().startswith(p + "."):
                    return True
    return False


def _normalize_mac_pattern(pat: str) -> str:
    """Strip MAC separators (: - . spaces) while preserving * and ? wildcards."""
    cleaned = re.sub(r"[:\-\.\s]+", "", pat.strip().lower())
    return cleaned


def match_mac_oui(mac_raw: str, raw_filter: str) -> bool:
    """
    Match normalized 12-hex MAC address against OUI prefixes or wildcard MAC patterns:
      - 00:1a:2b  -> treated as OUI prefix 001a2b*
      - 001a2b    -> treated as OUI prefix 001a2b*
      - 00:1a:2b:* / 00:1a:??:* / *44:55 -> glob wildcard
      - Full 12-hex MAC -> exact match
    """
    patterns = _split_patterns(raw_filter)
    if not patterns:
        return True
    if not mac_raw:
        return False
    m_low = re.sub(r"[^0-9a-f]", "", str(mac_raw).lower())
    if not m_low:
        return False
    for pat in patterns:
        norm_p = _normalize_mac_pattern(pat)
        if not norm_p:
            continue
        if "*" in norm_p or "?" in norm_p:
            if fnmatch.fnmatchcase(m_low, norm_p):
                return True
        elif len(norm_p) < 12:
            if m_low.startswith(norm_p):
                return True
        else:
            if m_low == norm_p:
                return True
    return False


def match_text_wildcard(candidates: List[str], raw_filter: str) -> bool:
    """
    Match any candidate string against comma-separated rules:
      - Contains * or ?: case-insensitive fnmatch glob (e.g. av*, *crestron*, nac_??)
      - Quoted "exact" or =exact: exact case-insensitive match
      - Plain text without wildcards: case-insensitive substring match
    """
    patterns = _split_patterns(raw_filter)
    if not patterns:
        return True
    nonempty = [c.strip().lower() for c in candidates if c and str(c).strip()]
    if not nonempty:
        return False

    for pat in patterns:
        p = pat.strip()
        if not p:
            continue
        exact_only = False
        if (len(p) >= 2 and p[0] == '"' and p[-1] == '"') or (len(p) >= 2 and p[0] == "'" and p[-1] == "'"):
            p = p[1:-1].strip()
            exact_only = True
        elif p.startswith("="):
            p = p[1:].strip()
            exact_only = True
        p_low = p.lower()
        if not p_low:
            continue

        if exact_only:
            if any(c == p_low for c in nonempty):
                return True
        elif "*" in p_low or "?" in p_low:
            if any(fnmatch.fnmatchcase(c, p_low) for c in nonempty):
                return True
        else:
            if any(p_low in c for c in nonempty):
                return True
    return False


def _mist_base(org_id: str, ui_host: str) -> str:
    if not org_id or not ui_host:
        return ""
    return f"{ui_host.rstrip('/')}/admin/?org_id={quote(org_id, safe='')}"


def _build_client_mist_url(org_id: str, ui_host: str, site_id: str, mac_raw: str, conn_type: str) -> str:
    base = _mist_base(org_id, ui_host)
    if not base or not site_id or not mac_raw:
        return ""
    route = "wiredClient" if conn_type == "Wired" else "client"
    return f"{base}#!dashboard/insights/{route}/{quote(mac_raw, safe='')}/today/{quote(site_id, safe='')}"


def _build_device_mist_url(org_id: str, ui_host: str, site_id: str, dev_id: str, dev_mac: str, is_switch: bool) -> str:
    base = _mist_base(org_id, ui_host)
    resolved_id = dev_id or mist_device_uuid_from_mac(dev_mac)
    if not base or not site_id or not resolved_id:
        return ""
    kind = "switch" if is_switch else "ap"
    return f"{base}#!{kind}/detail/{quote(resolved_id, safe='')}/{quote(site_id, safe='')}"


def _build_site_mist_url(org_id: str, ui_host: str, site_id: str) -> str:
    base = _mist_base(org_id, ui_host)
    if not base or not site_id:
        return ""
    return f"{base}#!dashboard/insights/site/{quote(site_id, safe='')}"


def _single_exact_vlan_param(raw_filter: str) -> Optional[str]:
    """If raw_filter is strictly comma-separated exact numeric VLAN IDs, return Mist query param."""
    pats = _split_patterns(raw_filter)
    if not pats or len(pats) > 20:
        return None
    if all(re.match(r"^\d{1,4}$", p) for p in pats):
        return ",".join(pats)
    return None


def _single_mac_api_param(raw_filter: str) -> Optional[str]:
    """If raw_filter is a single OUI prefix or MAC glob (no ?), return Mist API mac param."""
    pats = _split_patterns(raw_filter)
    if len(pats) != 1:
        return None
    norm = _normalize_mac_pattern(pats[0])
    if not norm or "?" in norm:
        return None
    if not re.match(r"^[0-9a-f\*]+$", norm):
        return None
    if "*" in norm:
        return norm
    return norm if len(norm) == 12 else f"{norm}*"


def _extract_wired_latest_port(item: Dict[str, Any]) -> Tuple[str, str, List[int], List[str], str]:
    """Extract (switch_mac, port_id, vlans, ips, port_usage) from a Mist wired_clients/search item."""
    smac = normalize_mac(
        item.get("device_mac")
        if not isinstance(item.get("device_mac"), list)
        else (item["device_mac"][0] if item["device_mac"] else "")
    )
    port_id = _first_nonempty(item.get("port_id"))
    port_usage = _first_nonempty(item.get("port_usage"))
    vlans: List[int] = []
    ips = _all_nonempty_strs(item.get("last_ip"), item.get("ip"))

    def add_vlan(val: Any):
        iv = _parse_int(val)
        if iv is not None and iv >= 0 and iv not in vlans:
            vlans.append(iv)

    raw_v = item.get("vlan")
    if isinstance(raw_v, list):
        for x in raw_v:
            add_vlan(x)
    else:
        add_vlan(raw_v)

    dmp = item.get("device_mac_port")
    if isinstance(dmp, list) and dmp:
        latest = None
        for entry in dmp:
            if not isinstance(entry, dict):
                continue
            add_vlan(entry.get("vlan"))
            for ip_x in _all_nonempty_strs(entry.get("ip")):
                if ip_x not in ips:
                    ips.append(ip_x)
            if latest is None or str(entry.get("when") or "") >= str(latest.get("when") or ""):
                latest = entry
        if isinstance(latest, dict):
            l_smac = normalize_mac(latest.get("device_mac"))
            if l_smac:
                smac = l_smac
            l_port = str(latest.get("port_id") or "").strip()
            if l_port:
                port_id = l_port
            if not port_usage:
                port_usage = str(latest.get("port_usage") or "").strip()

    return smac, port_id, vlans, ips, port_usage


def extract_port_profiles_from_templates(templates: List[Dict[str, Any]]) -> List[str]:
    """Return sorted unique Port Profile (port_usage) names defined in org switch templates."""
    names: Set[str] = set()
    for tpl in templates or []:
        if not isinstance(tpl, dict):
            continue
        pu = tpl.get("port_usages")
        if isinstance(pu, dict):
            for k in pu.keys():
                s = str(k or "").strip()
                if s:
                    names.add(s)
    return sorted(names, key=lambda s: s.lower())


def query_client_inventory(
    session: requests.Session,
    api_host: str,
    ui_host: str,
    org_id: str,
    filters: Dict[str, Any],
    site_name_map: Optional[Dict[str, str]] = None,
    switch_info_map: Optional[Dict[str, Dict[str, Any]]] = None,
    ap_info_map: Optional[Dict[str, Dict[str, Any]]] = None,
    max_pages_per_source: int = 20,
) -> Dict[str, Any]:
    """
    Strictly read-only multi-filter client inventory across the entire Mist org or a single site.
    Supports Wired + Wireless clients with wildcards across VLAN, Subnet/CIDR, MAC/OUI,
    Port Profile, Device Type/Manufacturer/OS, SSID, Username, and Hostname.
    """
    site_id = str(filters.get("site_id") or "all").strip() or "all"
    if site_id.lower() in ("all", "org", "entire_org", "*"):
        site_id = "all"
    conn_type = str(filters.get("conn_type") or "all").strip().lower()
    if conn_type not in ("all", "wired", "wireless"):
        conn_type = "all"
    duration_raw = str(filters.get("duration") or "24h").strip().lower()
    mist_dur = DURATION_MAP.get(duration_raw, "1d")
    display_dur = "24h" if mist_dur == "1d" else mist_dur

    f_vlan = str(filters.get("vlan") or "").strip()
    f_subnet = str(filters.get("subnet") or "").strip()
    f_mac_oui = str(filters.get("mac_oui") or "").strip()
    f_port_profile = str(filters.get("port_profile") or "").strip()
    f_device_type = str(filters.get("device_type") or "").strip()
    f_ssid = str(filters.get("ssid") or "").strip()
    f_username = str(filters.get("username") or "").strip()
    f_hostname = str(filters.get("hostname") or "").strip()
    enrich_profiles = bool(filters.get("enrich_port_profiles", True))

    sites = dict(site_name_map or {})
    sw_map = dict(switch_info_map or {})
    ap_map = dict(ap_info_map or {})
    warnings: List[str] = []

    # Smart connection-type pruning:
    # - SSID filter only applies to Wireless clients
    # - Port Profile filter only applies to Wired clients
    want_wired = conn_type in ("all", "wired") and not f_ssid
    want_wireless = conn_type in ("all", "wireless") and not f_port_profile

    if f_ssid and f_port_profile:
        # Impossible for a single client row to have both a wireless SSID and a wired switch port profile
        return {
            "clients": [],
            "total": 0,
            "summary": {"total": 0, "wired": 0, "wireless": 0, "sites_count": 0, "vlans_count": 0, "truncated": False},
            "filters_applied": filters,
            "warnings": ["SSID applies to Wireless clients and Port Profile applies to Wired clients; clear one to match results."],
            "duration": display_dur,
        }

    # Ensure site & switch name lookups are populated if caller didn't have them cached
    if not sites:
        try:
            r = session.get(f"{api_host}/api/v1/orgs/{org_id}/sites", timeout=15)
            if r.status_code == 429:
                raise MistRateLimitError("Juniper Mist API rate limit reached (HTTP 429).")
            if r.ok and isinstance(r.json(), list):
                for s in r.json():
                    if isinstance(s, dict) and s.get("id"):
                        sites[str(s["id"])] = str(s.get("name") or s["id"])
        except MistRateLimitError:
            raise
        except Exception as exc:
            warnings.append(f"sites lookup: {exc}")

    if want_wired and not sw_map:
        try:
            r = session.get(
                f"{api_host}/api/v1/orgs/{org_id}/stats/devices",
                params={"type": "switch", "status": "all", "limit": 1000},
                timeout=20,
            )
            if r.status_code == 429:
                raise MistRateLimitError("Juniper Mist API rate limit reached (HTTP 429).")
            if r.ok and isinstance(r.json(), list):
                for d in r.json():
                    if not isinstance(d, dict):
                        continue
                    sm = normalize_mac(d.get("mac"))
                    if sm:
                        sw_map[sm] = {
                            "name": str(d.get("name") or format_mac(sm)),
                            "id": str(d.get("id") or ""),
                            "site_id": str(d.get("site_id") or ""),
                        }
        except MistRateLimitError:
            raise
        except Exception as exc:
            warnings.append(f"switch names: {exc}")

    if want_wireless and not ap_map:
        try:
            r = session.get(
                f"{api_host}/api/v1/orgs/{org_id}/stats/devices",
                params={"type": "ap", "status": "all", "limit": 1000},
                timeout=20,
            )
            if r.status_code == 429:
                raise MistRateLimitError("Juniper Mist API rate limit reached (HTTP 429).")
            if r.ok and isinstance(r.json(), list):
                for d in r.json():
                    if not isinstance(d, dict):
                        continue
                    am = normalize_mac(d.get("mac"))
                    if am:
                        ap_map[am] = {
                            "name": str(d.get("name") or format_mac(am)),
                            "id": str(d.get("id") or ""),
                            "site_id": str(d.get("site_id") or ""),
                        }
        except MistRateLimitError:
            raise
        except Exception as exc:
            warnings.append(f"AP names: {exc}")

    exact_vlan_param = _single_exact_vlan_param(f_vlan)
    mac_api_param = _single_mac_api_param(f_mac_oui)

    # Port Profile pre-index: if user explicitly filtered by port_profile, resolve matching switch ports first
    # so we can target wired_clients/search to ONLY switches with matching port profiles!
    port_lookup: Dict[Tuple[str, str], Dict[str, Any]] = {}
    matching_profile_switches: Optional[Set[str]] = None
    matching_profile_ports: Optional[Set[Tuple[str, str]]] = None

    if want_wired and f_port_profile:
        try:
            port_params: Dict[str, Any] = {"device_type": "switch", "limit": 1000}
            if site_id != "all":
                # Filter switch MACs to this site if known to cut pages dramatically
                site_sw_macs = [sm for sm, info in sw_map.items() if info.get("site_id") == site_id]
                if site_sw_macs and len(site_sw_macs) <= 25:
                    port_params["mac"] = ",".join(site_sw_macs)
            all_ports = _mist_search_get(
                session,
                api_host,
                f"/api/v1/orgs/{org_id}/stats/ports/search",
                port_params,
                max_pages=min(15, max_pages_per_source),
            )
            matching_profile_switches = set()
            matching_profile_ports = set()
            for p in all_ports:
                if not isinstance(p, dict):
                    continue
                if site_id != "all" and str(p.get("site_id") or "") != site_id:
                    continue
                sm = normalize_mac(p.get("mac"))
                pid = str(p.get("port_id") or "").strip().lower()
                pu = str(p.get("port_usage") or "").strip()
                if sm and pid:
                    port_lookup[(sm, pid)] = p
                    if pu and match_text_wildcard([pu], f_port_profile):
                        matching_profile_switches.add(sm)
                        matching_profile_ports.add((sm, pid))
        except MistRateLimitError:
            raise
        except Exception as exc:
            warnings.append(f"port profile lookup: {exc}")

    truncated = False

    def fetch_wired_raw() -> List[Dict[str, Any]]:
        nonlocal truncated
        if not want_wired:
            return []
        if matching_profile_switches is not None and len(matching_profile_switches) == 0:
            return []

        base_params: Dict[str, Any] = {"duration": mist_dur, "limit": 1000}
        if site_id != "all":
            base_params["site_id"] = site_id
        if exact_vlan_param:
            base_params["vlan"] = exact_vlan_param
        if mac_api_param:
            base_params["mac"] = mac_api_param
        # Single username/hostname text pushdown when no other text conflict
        u_pats = _split_patterns(f_username)
        h_pats = _split_patterns(f_hostname)
        if len(u_pats) == 1 and "?" not in u_pats[0] and not h_pats:
            u_tok = u_pats[0].strip('"\'=')
            base_params["text"] = u_tok if "*" in u_tok else f"*{u_tok}*"
        elif len(h_pats) == 1 and "?" not in h_pats[0] and not u_pats:
            h_tok = h_pats[0].strip('"\'=')
            base_params["text"] = h_tok if "*" in h_tok else f"*{h_tok}*"

        rows: List[Dict[str, Any]] = []
        try:
            if matching_profile_switches is not None and len(matching_profile_switches) <= 200:
                sw_list = sorted(matching_profile_switches)
                for i in range(0, len(sw_list), 25):
                    chunk = sw_list[i : i + 25]
                    p_chunk = dict(base_params)
                    p_chunk["device_mac"] = ",".join(chunk)
                    batch = _mist_search_get(
                        session,
                        api_host,
                        f"/api/v1/orgs/{org_id}/wired_clients/search",
                        p_chunk,
                        max_pages=4,
                    )
                    rows.extend(batch)
            else:
                rows = _mist_search_get(
                    session,
                    api_host,
                    f"/api/v1/orgs/{org_id}/wired_clients/search",
                    base_params,
                    max_pages=max_pages_per_source,
                )
                if len(rows) >= max_pages_per_source * 1000:
                    truncated = True
        except MistRateLimitError:
            raise
        except Exception as exc:
            warnings.append(f"wired_clients/search: {exc}")
        return rows

    def fetch_wireless_raw() -> List[Dict[str, Any]]:
        nonlocal truncated
        if not want_wireless:
            return []
        params: Dict[str, Any] = {"duration": mist_dur, "limit": 1000}
        if site_id != "all":
            params["site_id"] = site_id
        if exact_vlan_param:
            params["vlan"] = exact_vlan_param
        if mac_api_param:
            params["mac"] = mac_api_param
        ssid_pats = _split_patterns(f_ssid)
        if len(ssid_pats) == 1 and "*" not in ssid_pats[0] and "?" not in ssid_pats[0]:
            params["ssid"] = ssid_pats[0].strip('"\'=')
        u_pats = _split_patterns(f_username)
        if len(u_pats) == 1 and "?" not in u_pats[0]:
            u_tok = u_pats[0].strip('"\'=')
            params["username"] = u_tok if "*" in u_tok else f"*{u_tok}*"
        h_pats = _split_patterns(f_hostname)
        if len(h_pats) == 1 and "?" not in h_pats[0]:
            h_tok = h_pats[0].strip('"\'=')
            params["hostname"] = h_tok if "*" in h_tok else f"*{h_tok}*"

        try:
            rows = _mist_search_get(
                session,
                api_host,
                f"/api/v1/orgs/{org_id}/clients/search",
                params,
                max_pages=max_pages_per_source,
            )
            if len(rows) >= max_pages_per_source * 1000:
                truncated = True
            return rows
        except MistRateLimitError:
            raise
        except Exception as exc:
            warnings.append(f"clients/search: {exc}")
            return []

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_w = pool.submit(fetch_wired_raw)
        f_wl = pool.submit(fetch_wireless_raw)
        wired_raw = f_w.result()
        wireless_raw = f_wl.result()

    # Normalize & filter wired clients
    wired_matched: List[Dict[str, Any]] = []
    seen_wired_macs: Dict[str, Dict[str, Any]] = {}

    for row in wired_raw:
        if not isinstance(row, dict):
            continue
        mac_raw = normalize_mac(row.get("mac"))
        if not mac_raw:
            continue
        row_sid = str(row.get("site_id") or "")
        if site_id != "all" and row_sid != site_id:
            continue

        smac, port_id, vlans, ips, port_usage = _extract_wired_latest_port(row)
        pinfo = port_lookup.get((smac, port_id.lower())) if (smac and port_id) else None
        if pinfo:
            if not port_usage and pinfo.get("port_usage"):
                port_usage = str(pinfo.get("port_usage")).strip()
            if not vlans and pinfo.get("port_vlan_id") is not None:
                pv = _parse_int(pinfo.get("port_vlan_id"))
                if pv is not None:
                    vlans.append(pv)

        # If we pre-indexed matching_profile_ports, enforce exact port match
        if matching_profile_ports is not None:
            if (smac, port_id.lower()) not in matching_profile_ports and not match_text_wildcard([port_usage], f_port_profile):
                continue

        if f_vlan and not match_vlan(vlans, f_vlan):
            continue
        if f_subnet and not match_subnet(ips, f_subnet):
            continue
        if f_mac_oui and not match_mac_oui(mac_raw, f_mac_oui):
            continue

        hostnames = _all_nonempty_strs(row.get("hostname"), row.get("dhcp_hostname"), row.get("dhcp_fqdn"))
        usernames = _all_nonempty_strs(row.get("username"), row.get("last_username"))
        mfg = _first_nonempty(row.get("manufacture"), row.get("mfg"))
        dev_os = _first_nonempty(row.get("os"))
        dev_family = _first_nonempty(row.get("family"), row.get("device"), row.get("device_type"))
        dev_model = _first_nonempty(row.get("model"))
        dhcp_vendor = _first_nonempty(row.get("dhcp_vendor_class_identifier"))

        if f_username and not match_text_wildcard(usernames, f_username):
            continue
        if f_hostname and not match_text_wildcard(hostnames, f_hostname):
            continue
        if f_device_type and not match_text_wildcard(
            [mfg, dev_os, dev_family, dev_model, dhcp_vendor, *hostnames],
            f_device_type,
        ):
            continue

        ts = _parse_int(row.get("timestamp")) or 0
        sw_info = sw_map.get(smac) or {}
        sw_name = str(sw_info.get("name") or (format_mac(smac) if smac else ""))
        sw_id = str(sw_info.get("id") or "")
        dev_type_lbl = " / ".join(x for x in (dev_family, dev_model, dev_os) if x) or dhcp_vendor or mfg or "Wired Device"
        auth_state = _first_nonempty(row.get("auth_state"), pinfo.get("auth_state") if pinfo else "")
        auth_method = _first_nonempty(row.get("auth_method"))

        rec = {
            "conn_type": "Wired",
            "mac": format_mac(mac_raw),
            "mac_raw": mac_raw,
            "oui": format_mac(mac_raw)[:8],
            "manufacture": mfg,
            "hostname": hostnames[0] if hostnames else "",
            "username": usernames[0] if usernames else "",
            "device_type": dev_type_lbl,
            "ip": ips[0] if ips else "",
            "all_ips": ips,
            "vlan": vlans[0] if vlans else None,
            "all_vlans": vlans,
            "site_id": row_sid,
            "site_name": sites.get(row_sid) or row_sid or "Unknown Site",
            "device_name": sw_name,
            "device_id": sw_id,
            "device_mac": format_mac(smac) if smac else "",
            "device_mac_raw": smac,
            "port_or_band": port_id,
            "port_profile": port_usage,
            "ssid": "",
            "auth_info": " / ".join(x for x in (auth_state, auth_method) if x),
            "last_seen": ts,
            "mist_client_url": _build_client_mist_url(org_id, ui_host, row_sid, mac_raw, "Wired"),
            "mist_device_url": _build_device_mist_url(org_id, ui_host, row_sid, sw_id, smac, is_switch=True),
            "mist_site_url": _build_site_mist_url(org_id, ui_host, row_sid),
        }
        prev = seen_wired_macs.get(mac_raw)
        if prev is None or ts >= prev["last_seen"]:
            seen_wired_macs[mac_raw] = rec

    wired_matched = list(seen_wired_macs.values())

    # Enrich matched wired clients with live Port Profile (port_usage) via stats/ports/search
    # (when not already fetched via the port_profile fast-path)
    if enrich_profiles and wired_matched:
        missing_sw_macs = sorted({
            r["device_mac_raw"]
            for r in wired_matched
            if r["device_mac_raw"] and not r["port_profile"] and (r["device_mac_raw"], r["port_or_band"].lower()) not in port_lookup
        })
        if missing_sw_macs:
            # Cap enrichment to 10 batches (250 switches = max 10 API calls) so quota stays protected
            chunks = [missing_sw_macs[i : i + 25] for i in range(0, min(len(missing_sw_macs), 250), 25)]

            def fetch_port_chunk(c_macs: List[str]) -> List[Dict[str, Any]]:
                try:
                    return _mist_search_get(
                        session,
                        api_host,
                        f"/api/v1/orgs/{org_id}/stats/ports/search",
                        {"device_type": "switch", "mac": ",".join(c_macs), "limit": 1000},
                        max_pages=2,
                    )
                except MistRateLimitError:
                    raise
                except Exception:
                    return []

            with ThreadPoolExecutor(max_workers=min(4, len(chunks))) as pool:
                for batch in pool.map(fetch_port_chunk, chunks):
                    for p in batch:
                        sm = normalize_mac(p.get("mac"))
                        pid = str(p.get("port_id") or "").strip().lower()
                        if sm and pid:
                            port_lookup[(sm, pid)] = p

            for r in wired_matched:
                if not r["port_profile"] and r["device_mac_raw"] and r["port_or_band"]:
                    pinfo = port_lookup.get((r["device_mac_raw"], r["port_or_band"].lower()))
                    if pinfo and pinfo.get("port_usage"):
                        r["port_profile"] = str(pinfo["port_usage"]).strip()

    # Final port_profile filter pass (in case fast-path wasn't used)
    if f_port_profile:
        wired_matched = [r for r in wired_matched if match_text_wildcard([r.get("port_profile") or ""], f_port_profile)]

    # Normalize & filter wireless clients
    seen_wireless_macs: Dict[str, Dict[str, Any]] = {}
    for row in wireless_raw:
        if not isinstance(row, dict):
            continue
        mac_raw = normalize_mac(row.get("mac"))
        if not mac_raw:
            continue
        row_sid = str(row.get("site_id") or "")
        if site_id != "all" and row_sid != site_id:
            continue

        vlans: List[int] = []
        for raw_v in (row.get("last_vlan"), row.get("vlan")):
            items = raw_v if isinstance(raw_v, list) else [raw_v]
            for x in items:
                iv = _parse_int(x)
                if iv is not None and iv >= 0 and iv not in vlans:
                    vlans.append(iv)
        ips = _all_nonempty_strs(row.get("last_ip"), row.get("ip"))

        if f_vlan and not match_vlan(vlans, f_vlan):
            continue
        if f_subnet and not match_subnet(ips, f_subnet):
            continue
        if f_mac_oui and not match_mac_oui(mac_raw, f_mac_oui):
            continue

        ssids = _all_nonempty_strs(row.get("last_ssid"), row.get("ssid"))
        usernames = _all_nonempty_strs(row.get("last_username"), row.get("username"))
        hostnames = _all_nonempty_strs(row.get("last_hostname"), row.get("hostname"))
        mfg = _first_nonempty(row.get("mfg"), row.get("manufacture"))
        dev_family = _first_nonempty(row.get("last_device"), row.get("device"), row.get("family"))
        dev_model = _first_nonempty(row.get("last_model"), row.get("model"))
        dev_os = _first_nonempty(row.get("last_os"), row.get("os"))

        if f_ssid and not match_text_wildcard(ssids, f_ssid):
            continue
        if f_username and not match_text_wildcard(usernames, f_username):
            continue
        if f_hostname and not match_text_wildcard(hostnames, f_hostname):
            continue
        if f_device_type and not match_text_wildcard(
            [mfg, dev_family, dev_model, dev_os, *hostnames],
            f_device_type,
        ):
            continue

        ap_mac = normalize_mac(
            row.get("last_ap")
            or row.get("ap_mac")
            or (row["ap"][0] if isinstance(row.get("ap"), list) and row["ap"] else row.get("ap"))
        )
        ap_info = ap_map.get(ap_mac) or {}
        ap_name = str(ap_info.get("name") or (format_mac(ap_mac) if ap_mac else ""))
        ap_id = str(ap_info.get("id") or "")
        band_raw = str(row.get("band") or "").strip().lower()
        band_lbl = "2.4 GHz" if band_raw.startswith("24") else ("5 GHz" if band_raw.startswith("5") else ("6 GHz" if band_raw.startswith("6") else band_raw))
        proto = str(row.get("protocol") or row.get("proto") or "").strip()
        band_port = " / ".join(x for x in (band_lbl, f"802.11{proto}" if proto else "") if x)
        dev_type_lbl = " / ".join(x for x in (dev_family, dev_model, dev_os) if x) or mfg or "Wireless Client"
        ts = _parse_int(row.get("timestamp")) or 0

        rec = {
            "conn_type": "Wireless",
            "mac": format_mac(mac_raw),
            "mac_raw": mac_raw,
            "oui": format_mac(mac_raw)[:8],
            "manufacture": mfg,
            "hostname": hostnames[0] if hostnames else "",
            "username": usernames[0] if usernames else "",
            "device_type": dev_type_lbl,
            "ip": ips[0] if ips else "",
            "all_ips": ips,
            "vlan": vlans[0] if vlans else None,
            "all_vlans": vlans,
            "site_id": row_sid,
            "site_name": sites.get(row_sid) or row_sid or "Unknown Site",
            "device_name": ap_name,
            "device_id": ap_id,
            "device_mac": format_mac(ap_mac) if ap_mac else "",
            "device_mac_raw": ap_mac,
            "port_or_band": band_port,
            "port_profile": "",
            "ssid": ssids[0] if ssids else "",
            "auth_info": _first_nonempty(row.get("last_psk_name"), row.get("psk_name")),
            "last_seen": ts,
            "mist_client_url": _build_client_mist_url(org_id, ui_host, row_sid, mac_raw, "Wireless"),
            "mist_device_url": _build_device_mist_url(org_id, ui_host, row_sid, ap_id, ap_mac, is_switch=False),
            "mist_site_url": _build_site_mist_url(org_id, ui_host, row_sid),
        }
        prev = seen_wireless_macs.get(mac_raw)
        if prev is None or ts >= prev["last_seen"]:
            seen_wireless_macs[mac_raw] = rec

    wireless_matched = list(seen_wireless_macs.values())
    all_clients = wired_matched + wireless_matched
    all_clients.sort(key=lambda c: (-int(c.get("last_seen") or 0), c["site_name"].lower(), c["mac"]))

    unique_sites = {c["site_name"] for c in all_clients if c.get("site_name")}
    unique_vlans = {c["vlan"] for c in all_clients if c.get("vlan") is not None}

    if truncated:
        warnings.append(
            f"Reached Mist pagination safety cap ({max_pages_per_source * 1000:,} raw records per source). "
            "Add a Site, OUI, VLAN, or SSID filter if you need narrower coverage."
        )

    return {
        "clients": all_clients,
        "total": len(all_clients),
        "summary": {
            "total": len(all_clients),
            "wired": len(wired_matched),
            "wireless": len(wireless_matched),
            "sites_count": len(unique_sites),
            "vlans_count": len(unique_vlans),
            "truncated": truncated,
        },
        "duration": display_dur,
        "filters_applied": {
            "site_id": site_id,
            "conn_type": conn_type,
            "duration": display_dur,
            "vlan": f_vlan,
            "subnet": f_subnet,
            "mac_oui": f_mac_oui,
            "port_profile": f_port_profile,
            "device_type": f_device_type,
            "ssid": f_ssid,
            "username": f_username,
            "hostname": f_hostname,
        },
        "warnings": warnings,
    }


def _safe_csv_cell(val: Any) -> str:
    s = "" if val is None else str(val)
    if s and s[0] in ("=", "+", "-", "@"):
        return "'" + s
    return s


def build_inventory_csv(clients: List[Dict[str, Any]], tz_name: str = "Europe/London") -> str:
    """Generate UTF-8 BOM CSV spreadsheet ready for Microsoft Excel / Google Sheets."""
    try:
        tzinfo = ZoneInfo(tz_name)
    except Exception:
        tzinfo = timezone.utc

    buf = io.StringIO()
    # UTF-8 BOM ensures Excel opens UTF-8 cleanly
    buf.write("\ufeff")
    writer = csv.writer(buf)
    writer.writerow([
        "Connection Type",
        "MAC Address",
        "OUI",
        "Manufacturer",
        "Hostname",
        "Username",
        "Device Type / OS",
        "IP Address",
        "VLAN",
        "Site",
        "Switch / AP",
        "Port / Band",
        "Port Profile",
        "SSID",
        "Auth / PSK",
        "Last Seen",
        "Mist Portal Link",
    ])
    for c in clients:
        ts = c.get("last_seen") or 0
        if isinstance(ts, (int, float)) and ts > 0:
            seen_str = datetime.fromtimestamp(float(ts), tz=tzinfo).strftime("%Y-%m-%d %H:%M:%S")
        else:
            seen_str = ""
        writer.writerow([
            _safe_csv_cell(c.get("conn_type", "")),
            _safe_csv_cell(c.get("mac", "")),
            _safe_csv_cell(c.get("oui", "")),
            _safe_csv_cell(c.get("manufacture", "")),
            _safe_csv_cell(c.get("hostname", "")),
            _safe_csv_cell(c.get("username", "")),
            _safe_csv_cell(c.get("device_type", "")),
            _safe_csv_cell(c.get("ip", "")),
            "" if c.get("vlan") is None else str(c["vlan"]),
            _safe_csv_cell(c.get("site_name", "")),
            _safe_csv_cell(c.get("device_name", "")),
            _safe_csv_cell(c.get("port_or_band", "")),
            _safe_csv_cell(c.get("port_profile", "")),
            _safe_csv_cell(c.get("ssid", "")),
            _safe_csv_cell(c.get("auth_info", "")),
            seen_str,
            _safe_csv_cell(c.get("mist_client_url", "")),
        ])
    return buf.getvalue()
