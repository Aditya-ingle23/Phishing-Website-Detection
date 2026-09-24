import re
import socket
from urllib.parse import urlparse

import requests
import whois
from bs4 import BeautifulSoup


def normalize_url(url):
    """Make sure the URL has a scheme."""
    url = url.strip()

    if not url:
        raise ValueError("URL cannot be empty.")

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    return url


def has_ip_address(host):
    """Check whether the hostname is an IP address."""
    if not host:
        return 1

    try:
        socket.inet_aton(host)
        return 1
    except socket.error:
        return -1


def url_length(url):
    """Classify URL length."""
    length = len(url)

    if length < 54:
        return -1
    elif length <= 75:
        return 0
    else:
        return 1


def has_shortening_service(url):
    """Check common URL-shortening services."""
    shortening_services = [
        "bit.ly",
        "goo.gl",
        "tinyurl.com",
        "ow.ly",
        "t.co",
        "is.gd",
        "buff.ly",
        "adf.ly",
        "bit.do",
        "cutt.ly",
        "shorturl.at"
    ]

    hostname = urlparse(url).netloc.lower()

    for service in shortening_services:
        if service in hostname:
            return 1

    return -1


def has_at_symbol(url):
    return 1 if "@" in url else -1


def double_slash_redirecting(url):
    """
    Detect additional // after the protocol.
    """
    body = url.split("://", 1)[-1]

    return 1 if "//" in body else -1


def prefix_suffix(url):
    """
    Check for '-' in the domain name.
    """
    hostname = urlparse(url).hostname

    if not hostname:
        return -1

    return 1 if "-" in hostname else -1


def subdomain_count(url):
    hostname = urlparse(url).hostname

    if not hostname:
        return -1

    parts = hostname.split(".")

    if len(parts) <= 2:
        return -1
    elif len(parts) == 3:
        return 0
    else:
        return 1


def ssl_state(url):
    """
    Basic HTTPS state.

    Important:
    This is only a basic URL-level approximation,
    not a complete certificate validation.
    """
    return 1 if urlparse(url).scheme == "https" else -1


def domain_registration_length(url):
    """
    Estimate domain registration age using WHOIS.
    """
    try:
        hostname = urlparse(url).hostname

        if not hostname:
            return -1

        information = whois.whois(hostname)

        creation_date = information.creation_date
        expiration_date = information.expiration_date

        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if isinstance(expiration_date, list):
            expiration_date = expiration_date[0]

        if creation_date is None or expiration_date is None:
            return -1

        days = (expiration_date - creation_date).days

        if days > 365:
            return -1
        else:
            return 1

    except Exception:
        return -1


def favicon_feature(html, url):
    if not html:
        return -1

    try:
        soup = BeautifulSoup(html, "html.parser")

        favicon = soup.find(
            "link",
            rel=lambda value: value and "icon" in str(value).lower()
        )

        if favicon:
            href = favicon.get("href", "")

            if href:
                parsed = urlparse(url)

                if href.startswith("/"):
                    return -1

                if parsed.netloc in href:
                    return -1

                return 1

        return -1

    except Exception:
        return -1


def port_feature(url):
    try:
        parsed = urlparse(url)

        if parsed.port is None:
            return -1

        if parsed.port in [80, 443]:
            return -1

        return 1

    except Exception:
        return -1


def https_token(url):
    """
    Detect suspicious use of 'https' inside the hostname/path.
    """
    hostname = urlparse(url).hostname or ""

    return 1 if "https" in hostname.lower() else -1


def request_url_feature(html, url):
    """
    Estimate external resource usage.
    """
    if not html:
        return -1

    try:
        soup = BeautifulSoup(html, "html.parser")
        page_domain = urlparse(url).netloc

        resources = []

        for tag in soup.find_all(["img", "script", "link"]):
            resource = (
                tag.get("src")
                or tag.get("href")
            )

            if resource:
                resources.append(resource)

        if not resources:
            return -1

        external = 0

        for resource in resources:
            if resource.startswith("http"):
                if page_domain not in resource:
                    external += 1

        ratio = external / len(resources)

        if ratio < 0.22:
            return -1
        elif ratio <= 0.61:
            return 0
        else:
            return 1

    except Exception:
        return -1


def anchor_feature(html, url):
    """
    Analyze links pointing to other domains.
    """
    if not html:
        return -1

    try:
        soup = BeautifulSoup(html, "html.parser")
        page_domain = urlparse(url).netloc

        anchors = soup.find_all("a")

        if not anchors:
            return -1

        external = 0

        for anchor in anchors:
            href = anchor.get("href")

            if href and href.startswith("http"):
                if page_domain not in href:
                    external += 1

        ratio = external / len(anchors)

        if ratio < 0.31:
            return -1
        elif ratio <= 0.67:
            return 0
        else:
            return 1

    except Exception:
        return -1


def links_in_tags(html, url):
    """
    Analyze links in HTML tags.
    """
    if not html:
        return -1

    try:
        soup = BeautifulSoup(html, "html.parser")
        page_domain = urlparse(url).netloc

        tags = soup.find_all(["meta", "script", "link"])

        if not tags:
            return -1

        external = 0

        for tag in tags:
            value = tag.get("href") or tag.get("src")

            if value and value.startswith("http"):
                if page_domain not in value:
                    external += 1

        ratio = external / len(tags)

        if ratio < 0.17:
            return -1
        elif ratio <= 0.81:
            return 0
        else:
            return 1

    except Exception:
        return -1


def sfh_feature(html, url):
    """
    Check form submission destinations.
    """
    if not html:
        return -1

    try:
        soup = BeautifulSoup(html, "html.parser")

        forms = soup.find_all("form")

        if not forms:
            return -1

        page_domain = urlparse(url).netloc

        external = 0

        for form in forms:
            action = form.get("action", "")

            if action.startswith("http"):
                if page_domain not in action:
                    external += 1

        if external == 0:
            return -1

        return 1

    except Exception:
        return -1


def submitting_to_email(html):
    if not html:
        return -1

    if re.search(
        r"mailto:",
        html,
        re.IGNORECASE
    ):
        return 1

    return -1


def abnormal_url(url):
    hostname = urlparse(url).hostname

    if not hostname:
        return 1

    return -1


def redirect_feature(response):
    if response is None:
        return -1

    try:
        redirects = len(response.history)

        if redirects == 0:
            return -1
        elif redirects <= 2:
            return 0
        else:
            return 1

    except Exception:
        return -1


def mouseover_feature(html):
    if not html:
        return -1

    return (
        1
        if re.search(
            r"onmouseover\s*=",
            html,
            re.IGNORECASE
        )
        else -1
    )


def right_click_feature(html):
    if not html:
        return -1

    return (
        1
        if re.search(
            r"event\.button\s*==\s*2|contextmenu",
            html,
            re.IGNORECASE
        )
        else -1
    )


def popup_feature(html):
    if not html:
        return -1

    suspicious = [
        "window.open",
        "alert(",
        "popup"
    ]

    html_lower = html.lower()

    return (
        1
        if any(x in html_lower for x in suspicious)
        else -1
    )


def iframe_feature(html):
    if not html:
        return -1

    soup = BeautifulSoup(html, "html.parser")

    return 1 if soup.find("iframe") else -1


def google_index_feature(url):
    """
    Cannot reliably determine Google indexing status
    without querying an external search service.

    We return the neutral value 0 rather than inventing it.
    """
    return 0


def web_traffic_feature(url):
    """
    Requires external traffic data.
    Neutral value used when unavailable.
    """
    return 0


def page_rank_feature(url):
    """
    Modern public PageRank data is not available
    directly from the URL.
    """
    return 0


def links_pointing_to_page(url):
    """
    Requires an external backlink database.
    """
    return 0


def statistical_report(url):
    """
    Cannot reliably determine from URL alone.
    """
    return 0


def extract_features(url):
    """
    Extract the 30 features expected by the XGBoost model.
    """

    url = normalize_url(url)

    try:
        response = requests.get(
            url,
            timeout=8,
            headers={
                "User-Agent":
                "Mozilla/5.0"
            },
            allow_redirects=True
        )

        html = response.text

    except Exception:
        response = None
        html = ""

    parsed = urlparse(url)

    hostname = parsed.hostname or ""

    features = {

        "having_IP_Address":
            has_ip_address(hostname),

        "URL_Length":
            url_length(url),

        "Shortining_Service":
            has_shortening_service(url),

        "having_At_Symbol":
            has_at_symbol(url),

        "double_slash_redirecting":
            double_slash_redirecting(url),

        "Prefix_Suffix":
            prefix_suffix(url),

        "having_Sub_Domain":
            subdomain_count(url),

        "SSLfinal_State":
            ssl_state(url),

        "Domain_registeration_length":
            domain_registration_length(url),

        "Favicon":
            favicon_feature(html, url),

        "port":
            port_feature(url),

        "HTTPS_token":
            https_token(url),

        "Request_URL":
            request_url_feature(html, url),

        "URL_of_Anchor":
            anchor_feature(html, url),

        "Links_in_tags":
            links_in_tags(html, url),

        "SFH":
            sfh_feature(html, url),

        "Submitting_to_email":
            submitting_to_email(html),

        "Abnormal_URL":
            abnormal_url(url),

        "Redirect":
            redirect_feature(response),

        "on_mouseover":
            mouseover_feature(html),

        "RightClick":
            right_click_feature(html),

        "popUpWidnow":
            popup_feature(html),

        "Iframe":
            iframe_feature(html),

        # These require external data sources.
        "age_of_domain": 0,

        "DNSRecord": 0,

        "web_traffic":
            web_traffic_feature(url),

        "Page_Rank":
            page_rank_feature(url),

        "Google_Index":
            google_index_feature(url),

        "Links_pointing_to_page":
            links_pointing_to_page(url),

        "Statistical_report":
            statistical_report(url),
    }

    return features