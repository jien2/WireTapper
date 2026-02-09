import base64
import json
import os
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import requests

LOG_PATH = os.getenv("SEARCH_AUDIT_LOG", "logs/provider_searches.jsonl")
REQUEST_TIMEOUT = int(os.getenv("HTTP_TIMEOUT_SECONDS", "20"))
MAX_RETRIES = int(os.getenv("HTTP_MAX_RETRIES", "4"))


def _enabled(name: str, default: str = "0") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _append_log(payload: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    with open(LOG_PATH, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, ensure_ascii=False) + "\n")


def _retry_delay(attempt: int, response: Optional[requests.Response] = None) -> float:
    retry_after = None
    if response is not None:
        retry_after = response.headers.get("Retry-After")
    if retry_after:
        try:
            return float(retry_after)
        except ValueError:
            pass
    return min(2 ** attempt, 30)


def request_with_retry(session: requests.Session, method: str, url: str, service_name: str, **kwargs: Any) -> requests.Response:
    kwargs.setdefault("timeout", REQUEST_TIMEOUT)
    last_response = None

    for attempt in range(MAX_RETRIES + 1):
        try:
            response = session.request(method=method, url=url, allow_redirects=True, **kwargs)
            status = response.status_code
            last_response = response

            if 200 <= status < 300:
                return response

            response_text = (response.text or "")[:200].lower()
            rate_limited = status == 429 or "rate limit" in response_text
            should_retry = rate_limited or status >= 500 or status in {408, 425}

            if should_retry and attempt < MAX_RETRIES:
                time.sleep(_retry_delay(attempt, response))
                continue

            return response
        except requests.RequestException:
            if attempt >= MAX_RETRIES:
                raise
            time.sleep(_retry_delay(attempt, last_response))

    raise RuntimeError(f"Unable to complete request to {service_name}")


def _shodan_search(session: requests.Session, query: str, limit: int) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    key = os.getenv("SHODAN_API_KEY", "").strip()
    if not key:
        return [], {"provider": "shodan", "status": "skipped", "reason": "missing SHODAN_API_KEY"}

    response = request_with_retry(
        session,
        "GET",
        "https://api.shodan.io/shodan/host/search",
        "Shodan",
        params={"key": key, "query": query, "limit": limit},
    )
    if response.status_code != 200:
        return [], {"provider": "shodan", "status": "error", "http_status": response.status_code, "body": response.text[:200]}

    payload = response.json()
    items = []
    for host in payload.get("matches", []):
        location = host.get("location") or {}
        items.append(
            {
                "source": "shodan",
                "lat": location.get("latitude"),
                "lon": location.get("longitude"),
                "ip": host.get("ip_str"),
                "vendor": host.get("org"),
                "info": (host.get("data") or "")[:80],
                "type": host.get("product") or "iot_device",
            }
        )
    return items, {"provider": "shodan", "status": "ok", "count": len(items)}


def _censys_search(session: requests.Session, query: str, limit: int) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    api_id = os.getenv("CENSYS_API_ID", "").strip()
    api_secret = os.getenv("CENSYS_API_SECRET", "").strip()
    if not api_id or not api_secret:
        return [], {"provider": "censys", "status": "skipped", "reason": "missing CENSYS_API_ID/CENSYS_API_SECRET"}

    response = request_with_retry(
        session,
        "POST",
        "https://search.censys.io/api/v2/hosts/search",
        "Censys",
        auth=(api_id, api_secret),
        json={"q": query, "per_page": min(limit, 25)},
    )
    if response.status_code != 200:
        return [], {"provider": "censys", "status": "error", "http_status": response.status_code, "body": response.text[:200]}

    payload = response.json()
    hits = payload.get("result", {}).get("hits", [])
    items = []
    for hit in hits:
        location = hit.get("location") or {}
        services = hit.get("services") or []
        service_name = services[0].get("service_name") if services else None
        items.append(
            {
                "source": "censys",
                "lat": location.get("coordinates", {}).get("latitude"),
                "lon": location.get("coordinates", {}).get("longitude"),
                "ip": hit.get("ip"),
                "vendor": hit.get("autonomous_system", {}).get("name"),
                "info": service_name or "internet_host",
                "type": "iot_device",
            }
        )
    return items, {"provider": "censys", "status": "ok", "count": len(items)}


def _netlas_search(session: requests.Session, query: str, limit: int) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    key = os.getenv("NETLAS_API_KEY", "").strip()
    if not key:
        return [], {"provider": "netlas", "status": "skipped", "reason": "missing NETLAS_API_KEY"}

    response = request_with_retry(
        session,
        "GET",
        "https://app.netlas.io/api/responses/",
        "Netlas",
        headers={"X-API-Key": key},
        params={"q": query, "size": limit},
    )
    if response.status_code != 200:
        return [], {"provider": "netlas", "status": "error", "http_status": response.status_code, "body": response.text[:200]}

    payload = response.json()
    items = []
    for item in payload.get("items", []):
        geo = item.get("geo") or {}
        items.append(
            {
                "source": "netlas",
                "lat": geo.get("lat"),
                "lon": geo.get("long"),
                "ip": item.get("ip"),
                "vendor": item.get("asn", {}).get("org"),
                "info": item.get("host") or "internet_host",
                "type": "iot_device",
            }
        )
    return items, {"provider": "netlas", "status": "ok", "count": len(items)}


def _fofa_search(session: requests.Session, query: str, limit: int) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    email = os.getenv("FOFA_EMAIL", "").strip()
    key = os.getenv("FOFA_API_KEY", "").strip()
    if not email or not key:
        return [], {"provider": "fofa", "status": "skipped", "reason": "missing FOFA_EMAIL/FOFA_API_KEY"}

    qbase64 = base64.b64encode(query.encode("utf-8")).decode("utf-8")
    response = request_with_retry(
        session,
        "GET",
        "https://fofa.info/api/v1/search/all",
        "FOFA",
        params={
            "email": email,
            "key": key,
            "qbase64": qbase64,
            "size": min(limit, 100),
            "fields": "ip,port,host,country_name,city,org",
        },
    )
    if response.status_code != 200:
        return [], {"provider": "fofa", "status": "error", "http_status": response.status_code, "body": response.text[:200]}

    payload = response.json()
    if payload.get("error"):
        return [], {"provider": "fofa", "status": "error", "body": payload.get("errmsg", "unknown fofa error")}

    items = []
    for row in payload.get("results", []):
        ip, port, host, country, city, org = (row + [None] * 6)[:6]
        items.append(
            {
                "source": "fofa",
                "lat": None,
                "lon": None,
                "ip": ip,
                "vendor": org,
                "info": f"{host}:{port} {city or country or ''}".strip(),
                "type": "iot_device",
            }
        )
    return items, {"provider": "fofa", "status": "ok", "count": len(items)}


def build_geo_queries(lat: float, lon: float) -> Dict[str, str]:
    radius = os.getenv("INTERNET_SEARCH_RADIUS_KM", "1")
    return {
        "shodan": f"geo:{lat},{lon},{radius}",
        "censys": f"location.coordinates: ({lon}, {lat})",
        "netlas": f"geo.lat:[{lat-0.1} TO {lat+0.1}] AND geo.long:[{lon-0.1} TO {lon+0.1}]",
        "fofa": f'ip="{lat},{lon}"',
    }


def run_internet_search(query: str, limit: int = 5, geo_queries: Optional[Dict[str, str]] = None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    providers = []
    if _enabled("SHODAN_ENABLED", "1"):
        providers.append(("shodan", _shodan_search))
    if _enabled("CENSYS_ENABLED", "0"):
        providers.append(("censys", _censys_search))
    if _enabled("NETLAS_ENABLED", "0"):
        providers.append(("netlas", _netlas_search))
    if _enabled("FOFA_ENABLED", "0"):
        providers.append(("fofa", _fofa_search))

    results: List[Dict[str, Any]] = []
    reports: List[Dict[str, Any]] = []

    with requests.Session() as session:
        for provider_name, provider_func in providers:
            provider_query = geo_queries.get(provider_name, query) if geo_queries else query
            try:
                provider_items, report = provider_func(session, provider_query, limit)
            except Exception as exc:  # noqa: BLE001
                provider_items = []
                report = {"provider": provider_name, "status": "exception", "error": str(exc)}

            results.extend(provider_items)
            report["query"] = provider_query
            reports.append(report)

            _append_log(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "provider": provider_name,
                    "query": provider_query,
                    "report": report,
                }
            )

    return results, reports
