# -*- coding: utf-8 -*-
r"""
Vuln Watch - latest vulnerability announcements desktop widget (small, always on top, one sharable .exe)

Controls: drag to move, double-click to refresh, right-click for the menu,
x to close. Position and language are remembered. Fetching runs in a background thread so the UI never freezes.

Sources (all public, free, no API key):
  CISA KEV   ... actively exploited vulnerabilities (vendor / product / date added / ransomware use);
                 severity filled in from the CNA rating on CVE.org
  NVD 2.0    ... recently published Critical / High CVEs (OS derived from CPE); public limit 5 req / 30 s respected
  Cisco      ... Cisco PSIRT advisories (Security Impact Rating, CVE list)
  Palo Alto  ... Palo Alto Networks advisories (CVSS from the CVE JSON record)
  Siemens    ... Siemens ProductCERT advisories (CVSS from the CSAF document)
  CISA ICS   ... CISA ICS advisories as CSAF files from CISA's public GitHub repository, multi-vendor OT (CVSS v3 / v4)
  MSRC       ... Microsoft's current monthly security updates (products such as Windows, MS severity, exploited flag)
  FortiGuard ... Fortinet PSIRT advisories (for FortiGate users)
  GitHub     ... Critical advisories for libraries / OSS
  EPSS       ... exploitation probability (FIRST)

Usage:
  GUI             : VulnWatch.exe            (python vuln_watch.py)
  console list    : VulnWatch.exe --report   -> prints the list and writes latest_report.md / .csv / .json
  JSON            : VulnWatch.exe --json
  data folder     : %LOCALAPPDATA%\VulnWatch  (position.json / state.json / cache.json / vuln-watch.log / latest_report.*)
Read-only: it only reads public feeds and never changes anything except its own files listed above.
"""
import argparse
import base64
import csv
import ctypes
import datetime as dt
import gzip
import io
import json
import os
import re
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import xml.etree.ElementTree as ET
from collections import OrderedDict

APP_NAME = 'Vuln Watch'
VERSION = '1.0'
DATA_DIR = os.path.join(os.environ.get('LOCALAPPDATA') or os.path.expanduser('~'), 'VulnWatch')
POS_FILE = os.path.join(DATA_DIR, 'position.json')
STATE_FILE = os.path.join(DATA_DIR, 'state.json')
CACHE_FILE = os.path.join(DATA_DIR, 'cache.json')
LOG_FILE = os.path.join(DATA_DIR, 'vuln-watch.log')
REPORT_MD = os.path.join(DATA_DIR, 'latest_report.md')
REPORT_CSV = os.path.join(DATA_DIR, 'latest_report.csv')
REPORT_JSON = os.path.join(DATA_DIR, 'latest_report.json')
USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) VulnWatch/' + VERSION
NVD_PAUSE_SEC = 7          # pause between NVD calls (public limit: 5 requests per 30 s)

URLS = {
    'kev': 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
    'kev_page': 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
    'cveorg': 'https://cveawg.mitre.org/api/cve/{cve}',
    'cve_page': 'https://www.cve.org/CVERecord?id={cve}',
    'nvd': 'https://services.nvd.nist.gov/rest/json/cves/2.0',
    'nvd_page': 'https://nvd.nist.gov/vuln/detail/{cve}',
    'epss': 'https://api.first.org/data/v1/epss?cve={cves}',
    'msrc_updates': 'https://api.msrc.microsoft.com/cvrf/v3.0/updates',
    'msrc_page': 'https://msrc.microsoft.com/update-guide/vulnerability/{cve}',
    'msrc_home': 'https://msrc.microsoft.com/update-guide/',
    'forti': 'https://filestore.fortinet.com/fortiguard/rss/ir.xml',
    'forti_page': 'https://fortiguard.fortinet.com/psirt',
    'cisco': 'https://sec.cloudapps.cisco.com/security/center/publicationService.x?criteria=exact&cves=&keyword=&last_published_date=&limit=30&offset=0&publicationTypeIDs=1&securityImpactRatings=&sort=-day_sir&title=',
    'cisco_page': 'https://sec.cloudapps.cisco.com/security/center/publicationListing.x',
    'pan': 'https://security.paloaltonetworks.com/rss.xml',
    'pan_json': 'https://security.paloaltonetworks.com/json/{id}',
    'pan_page': 'https://security.paloaltonetworks.com/',
    'siemens': 'https://cert-portal.siemens.com/productcert/rss/advisories.atom',
    'siemens_csaf': 'https://cert-portal.siemens.com/productcert/csaf/{id}.json',
    'siemens_page': 'https://www.siemens.com/global/en/products/services/cert.html',
    'ics_changes': 'https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/changes.csv',
    'ics_raw': 'https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/{path}',
    'ics_page': 'https://www.cisa.gov/news-events/cybersecurity-advisories?f%5B0%5D=advisory_type%3A95',
    'github': 'https://api.github.com/advisories?severity=critical&sort=published&direction=desc&per_page=30',
    'github_page': 'https://github.com/advisories',
}
SEV_RANK = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1, 'UNKNOWN': 0}
SEV_SHORT = {'CRITICAL': 'CRIT', 'HIGH': 'HIGH', 'MEDIUM': 'MED', 'LOW': 'LOW', 'UNKNOWN': '?'}
SRC_ORDER = ['KEV', 'MSRC', 'CISCO', 'PAN', 'FORTI', 'SIEMENS', 'ICS', 'NVD', 'GH']   # priority when the same CVE comes from several sources (name / URL)
VENDOR_SRCS = ('FORTI', 'CISCO', 'PAN', 'SIEMENS', 'ICS')                             # vendor advisory feeds (the Vendors tab)
NETOT_PREFIXES = ('Network', 'FortiOS', 'Cisco', 'Device / OT', 'Hypervisor')         # platforms shown in the Network / OT tab

# ---- UI strings ----
L = {
    'title': 'VULN WATCH  latest vulnerabilities', 'all': 'All', 'kev': 'Exploited', 'crit': 'Critical', 'high': 'High',
    'win': 'Windows / MS', 'netot': 'Network / OT', 'vendors': 'Vendors', 'loading': 'loading…', 'updating': 'updating',
    'updated': 'updated {t}', 'next': 'next in {m} min', 'nodata': 'no data: {s}', 'new': '{n} new',
    'col_sev': 'Level', 'col_date': 'Date', 'col_id': 'ID', 'col_name': 'Name', 'col_os': 'OS / product',
    'hint': 'click a row for details, double-click to open the advisory \u00B7 drag the corner / edges to resize, the header dividers to set column widths (double-click = reset) \u00B7 Ctrl + wheel = text size', 'refresh': 'Refresh now', 'open': 'Open advisory',
    'folder': 'Open data folder', 'report': 'Write report (md / csv)', 'close': 'Close',
    'exploited': 'exploited', 'ransom': 'ransomware', 'due': 'due', 'epss': 'EPSS', 'src': 'source', 'score': 'score',
    'empty': 'nothing to show', 'counts': 'Exploited {k} · Critical {c} · High {h}  (last {d} days)',
    'toast_title': 'Vuln Watch: {n} new serious vulnerabilities',
}

# ---- helpers ------------------------------------------------------------------------------
def ensure_dir():
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
    except Exception:
        pass


def log(msg):
    try:
        ensure_dir()
        if os.path.exists(LOG_FILE) and os.path.getsize(LOG_FILE) > 300_000:   # keep the log small
            os.replace(LOG_FILE, LOG_FILE + '.old')
        with open(LOG_FILE, 'a', encoding='utf-8') as f:
            f.write('{} {}\n'.format(dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S'), msg))
    except Exception:
        pass


def http_get(url, timeout=30, accept='application/json, application/xml;q=0.9, */*;q=0.8'):
    """Plain GET of a public feed (gzip handled). Returns a UTF-8 string."""
    req = urllib.request.Request(url, headers={'User-Agent': USER_AGENT, 'Accept': accept, 'Accept-Encoding': 'gzip'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read()
        if (r.headers.get('Content-Encoding') or '').lower() == 'gzip' or data[:2] == b'\x1f\x8b':
            data = gzip.decompress(data)
    return data.decode('utf-8', errors='replace')


def get_json(url, timeout=30, accept='application/json'):
    return json.loads(http_get(url, timeout, accept))


def load_json_file(path, default):
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return default


def save_json_file(path, obj):
    try:
        ensure_dir()
        tmp = path + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(obj, f, ensure_ascii=False, indent=1)
        os.replace(tmp, path)
    except Exception as e:
        log('save {}: {}'.format(path, e))


def sev_from_score(score):
    try:
        s = float(score)
    except (TypeError, ValueError):
        return 'UNKNOWN'
    if s >= 9.0:
        return 'CRITICAL'
    if s >= 7.0:
        return 'HIGH'
    if s >= 4.0:
        return 'MEDIUM'
    if s > 0:
        return 'LOW'
    return 'UNKNOWN'


def norm_sev(s):
    s = (s or '').strip().upper()
    if s.startswith('C'):
        return 'CRITICAL'
    if s.startswith('H') or s == 'IMPORTANT':
        return 'HIGH'
    if s.startswith('M'):
        return 'MEDIUM'
    if s.startswith('L'):
        return 'LOW'
    return 'UNKNOWN'


TAG_RE = re.compile(r'<[^>]+>')


def clean(s, max_len=200):
    t = TAG_RE.sub(' ', s or '')
    t = (t.replace('&lt;', '<').replace('&gt;', '>').replace('&amp;', '&').replace('&nbsp;', ' ').replace('&quot;', '"')
         .replace('&#13;', ' ').replace('&#39;', "'"))
    t = re.sub(r'\s+', ' ', t).strip()
    return t if len(t) <= max_len else t[:max_len - 1] + '…'


PRODUCT_PATS = [
    r'^(?:A |An )?(?:[\w-]+ )?vulnerability(?:, which was classified as \w+,)? (?:has been found|was found|was determined|was identified|was discovered|exists|classified as \w+,? (?:has been found|was found)) in (?:the )?([^.,;]{3,70}?)(?:\.|,| allow| that | which | could | before | through | up to | prior | version| \d| - )',
    r'^(?:The )?([A-Z][^.,;]{2,70}?) (?:before|through|prior to|up to|versions?|v\d|\d+\.\d|contains|allows|is vulnerable|has|could allow|does not|fails|uses|permits|suffers)',
    r'^(?:A |An )?[^.]{0,90}? (?:in|of|affecting) (?:the )?([A-Z][^.,;]{2,60}?)(?: allow| could| before| through| prior| version| that| which| \d|,|\.)',
]


def guess_product(desc):
    """Guess the product name from the start of a description (e.g. 'Veeam Backup & Replication'); '' if none."""
    d = clean(desc, 300)
    for pat in PRODUCT_PATS:
        m = re.search(pat, d)
        if m:
            name = m.group(1).strip(' -:')
            if 3 <= len(name) <= 70 and not name.lower().startswith(('a ', 'an ', 'the ', 'this ', 'multiple ')):
                return name
    return ''


def nvd_name(vendor, product, desc):
    prod = guess_product(desc)
    if not prod and product:
        prod = (product if not vendor or vendor.lower() in product.lower() else vendor + ' ' + product).title()
    short = clean(desc, 100)
    if prod and not short.lower().startswith(prod.lower()[:12]):
        return prod + ' — ' + short
    return short


def cve_in(text):
    m = re.search(r'CVE-\d{4}-\d{4,}', text or '', re.I)
    return m.group(0).upper() if m else ''


def parse_date(s):
    """Normalise the date formats of the feeds to 'YYYY-MM-DD' ('' on failure)."""
    if not s:
        return ''
    s = str(s).strip()
    m = re.match(r'(\d{4})-(\d{2})-(\d{2})', s)
    if m:
        return '{}-{}-{}'.format(*m.groups())
    for fmt in ('%a, %d %b %Y %H:%M:%S %z', '%a, %d %b %Y %H:%M:%S %Z', '%a, %d %b %Y %H:%M:%S',
                '%a, %d %b %y %H:%M:%S %z', '%a, %d %b %y %H:%M:%S %Z', '%a, %d %b %y %H:%M:%S'):
        try:
            return dt.datetime.strptime(s, fmt).strftime('%Y-%m-%d')
        except ValueError:
            pass
    return ''


PLATFORM_RULES = [   # (regex, label), evaluated top to bottom
    (r'windows|microsoft (?!azure|365|copilot|edge|office|sharepoint|exchange|sql|dynamics|teams|defender)', 'Windows'),
    (r'cisco', 'Cisco (IOS / ASA / FTD)'),
    (r'fortios|fortigate|fortinet|forti[a-z]+', 'FortiOS / Fortinet'),
    (r'macos|mac os|ipados|\bios\b|iphone|ipad|apple|safari|watchos|tvos|visionos', 'Apple (macOS / iOS)'),
    (r'android|pixel|samsung mobile|mediatek|qualcomm', 'Android'),
    (r'linux|debian|ubuntu|red ?hat|rhel|suse|fedora|centos|rocky|alma|\bkernel\b', 'Linux'),
    (r'\baix\b|solaris|hp-ux|freebsd|openbsd', 'Unix'),
    (r'junos|juniper|palo alto|pan-os|sonicwall|ivanti|pulse secure|citrix|netscaler|\bf5\b|big-ip|zyxel|tp-link|netgear|d-link|mikrotik|router|switch|firewall|\bvpn\b', 'Network device'),
    (r'vmware|esxi|vcenter|vsphere|hyper-v|proxmox|\bxen\b', 'Hypervisor'),
    (r'chrome|chromium|firefox|\bedge\b|browser', 'Browser'),
    (r'azure|\baws\b|amazon web|google cloud|\bgcp\b|microsoft 365|copilot|sharepoint online|saas|cloud', 'Cloud / SaaS'),
    (r'wordpress|drupal|joomla|typo3|\bphp\b|\bcms\b|plugin|theme', 'Web (CMS / PHP)'),
    (r'\bplc\b|\bhmi\b|scada|siemens|schneider|rockwell|mitsubishi|omron|honeywell|danfoss|firmware|camera|\bnvr\b|\bdvr\b|printer|\biot\b|modbus|controller|inverter', 'Device / OT firmware'),
    (r'office|excel|\bword\b|outlook|exchange|sharepoint|sql server|\.net|dynamics|teams|visual studio', 'Windows (Microsoft app)'),
    (r'synology|qnap|\bnas\b|backup|veeam|acronis', 'NAS / Backup appliance'),
    (r'\bnpm\b|pypi|maven|nuget|rubygems|crates|golang|\bgo\b|composer|\bjava\b|python|\bnode', 'Library / Framework'),
]


def platform_of(vendor='', product='', cpes=(), platforms=(), extra=''):
    """Derive an OS / platform label from vendor, product, CPEs and platform hints."""
    os_cpe = []
    words = []
    for c in cpes or ():
        p = c.split(':')
        if len(p) > 4:
            words.append(p[3] + ' ' + p[4])
            if p[2] == 'o':
                os_cpe.append(p[4])
    txt = ' '.join([vendor or '', product or '', ' '.join(platforms or ()), ' '.join(words), extra or '']).lower()
    for rx, name in PLATFORM_RULES:
        if re.search(rx, txt):
            return name
    if os_cpe:
        return os_cpe[0].replace('_', ' ').title()
    if vendor:
        return 'App ({})'.format(vendor)
    return 'Software'


def new_item(src, id_, name, vendor='', product='', platform='', sev='UNKNOWN', score=None, date='', url='', desc='', exploited=False):
    return {'src': [src], 'id': id_, 'cve': cve_in(id_) or cve_in(name), 'name': name, 'vendor': vendor,
            'product': product, 'platform': platform, 'sev': sev, 'score': score, 'date': date, 'url': url, 'desc': desc,
            'exploited': bool(exploited), 'ransom': '', 'epss': None, 'due': ''}


def parse_cve5(d):
    """Severity, score, platforms, products, title and description from a CVE JSON 5.x record (CVE.org, Palo Alto)."""
    info = {'sev': 'UNKNOWN', 'score': None, 'platforms': [], 'products': [], 'title': '', 'desc': ''}
    containers = d.get('containers', {}) or {}
    cna = containers.get('cna', {}) or {}
    best = None
    for m in cna.get('metrics', []) or []:
        for k in ('cvssV4_0', 'cvssV3_1', 'cvssV3_0'):
            if k in m and not best:
                best = m[k]
    if not best:
        for adp in containers.get('adp', []) or []:
            for m in adp.get('metrics', []) or []:
                for k in ('cvssV4_0', 'cvssV3_1', 'cvssV3_0'):
                    if k in m and not best:
                        best = m[k]
    if best:
        info['score'] = best.get('baseScore')
        info['sev'] = norm_sev(best.get('baseSeverity')) if best.get('baseSeverity') else sev_from_score(info['score'])
    for a in cna.get('affected', []) or []:
        for pl in a.get('platforms', []) or []:
            if pl and str(pl) not in info['platforms']:
                info['platforms'].append(str(pl))
        if a.get('product') and str(a['product']) not in info['products']:
            info['products'].append(str(a['product']))
    info['title'] = str(cna.get('title') or '')
    info['desc'] = next((x.get('value', '') for x in cna.get('descriptions', []) or [] if str(x.get('lang', 'en')).startswith('en')), '')
    return info


# ---- fetchers (each source is independent; one failing does not affect the others) -------------------------------------------
class Fetcher:
    def __init__(self, days=7, progress=None):
        self.days = days
        self.since = (dt.datetime.now() - dt.timedelta(days=days)).strftime('%Y-%m-%d')
        self.progress = progress or (lambda s: None)
        self.errors = OrderedDict()
        self.cache = load_json_file(CACHE_FILE, {})     # CVE.org enrichment cache (survives restarts)
        self.cache_dirty = False

    def enrich(self, key, url):
        """CVE JSON 5 enrichment (CVE.org, Palo Alto) with a 14-day cache."""
        c = self.cache.get(key)
        if c and c.get('t', '') > (dt.datetime.now() - dt.timedelta(days=14)).strftime('%Y-%m-%d'):
            return c
        info = {'sev': 'UNKNOWN', 'score': None, 'platforms': [], 'products': [], 'title': '', 'desc': '',
                't': dt.datetime.now().strftime('%Y-%m-%d')}
        try:
            info.update(parse_cve5(get_json(url, 20)))
            self.cache[key] = info
            self.cache_dirty = True
        except Exception as e:
            log('enrich {}: {}'.format(key, e))
        return info

    # CVE.org: CNA CVSS severity and affected.platforms (OS). KEV itself carries no severity.
    def cveorg(self, cve):
        return self.enrich(cve, URLS['cveorg'].format(cve=cve))

    def kev(self):
        self.progress('CISA KEV')
        d = get_json(URLS['kev'], 60)
        vulns = sorted(d.get('vulnerabilities', []), key=lambda v: v.get('dateAdded', ''), reverse=True)
        recent = [v for v in vulns if v.get('dateAdded', '') >= self.since]
        if len(recent) < 10:                      # show at least 12 even in a quiet week
            recent = vulns[:12]
        recent = recent[:40]
        items = []
        for i, v in enumerate(recent):
            cve = v.get('cveID', '')
            it = new_item('KEV', cve, v.get('vulnerabilityName', ''), v.get('vendorProject', ''), v.get('product', ''),
                          date=parse_date(v.get('dateAdded')), url=URLS['cve_page'].format(cve=cve),
                          desc=clean(v.get('shortDescription', ''), 400), exploited=True)
            it['ransom'] = v.get('knownRansomwareCampaignUse', '')
            it['due'] = parse_date(v.get('dueDate'))
            req = clean(v.get('requiredAction', ''), 160)
            if req:
                it['desc'] += '  [Required action] ' + req
            platforms = []
            if i < 15:                             # enrich only the newest 15 via CVE.org (cached)
                self.progress('CVE.org {}/15'.format(i + 1))
                info = self.cveorg(cve)
                it['sev'], it['score'], platforms = info['sev'], info['score'], info['platforms']
            it['platform'] = platform_of(it['vendor'], it['product'], (), platforms)
            items.append(it)
        if self.cache_dirty:
            save_json_file(CACHE_FILE, self.cache)
            self.cache_dirty = False
        return items

    def _nvd_query(self, severity, days):
        end = dt.datetime.now()
        start = end - dt.timedelta(days=days)
        q = {'cvssV3Severity': severity, 'pubStartDate': start.strftime('%Y-%m-%dT00:00:00.000'),
             'pubEndDate': end.strftime('%Y-%m-%dT23:59:59.999'), 'resultsPerPage': '200'}
        d = get_json(URLS['nvd'] + '?' + urllib.parse.urlencode(q), 60)
        items = []
        for v in d.get('vulnerabilities', []):
            c = v.get('cve', {})
            cve = c.get('id', '')
            metrics = c.get('metrics', {})
            best = None
            for k in ('cvssMetricV31', 'cvssMetricV40', 'cvssMetricV30', 'cvssMetricV2'):
                lst = metrics.get(k) or []
                prim = [m for m in lst if m.get('type') == 'Primary'] or lst
                if prim and not best:
                    best = prim[0]
            score = sev = None
            if best:
                score = best.get('cvssData', {}).get('baseScore')
                sev = norm_sev(best.get('cvssData', {}).get('baseSeverity') or best.get('baseSeverity') or sev_from_score(score))
            cpes = []
            for cf in c.get('configurations', []) or []:
                for n in cf.get('nodes', []) or []:
                    for mm in n.get('cpeMatch', []) or []:
                        cpes.append(mm.get('criteria', ''))
            desc = next((x.get('value', '') for x in c.get('descriptions', []) if x.get('lang') == 'en'), '')
            vendor = product = ''
            for cp in cpes:
                p = cp.split(':')
                if len(p) > 4:
                    vendor, product = p[3].replace('_', ' '), p[4].replace('_', ' ')
                    break
            name = c.get('cisaVulnerabilityName') or nvd_name(vendor, product, desc)
            it = new_item('NVD', cve, name, vendor, product, platform_of(vendor, product, cpes, (), desc[:300]),
                          sev or 'UNKNOWN', score, parse_date(c.get('published')), URLS['nvd_page'].format(cve=cve),
                          clean(desc, 400), bool(c.get('cisaExploitAdd')))
            items.append(it)
        return items

    def nvd(self):
        self.progress('NVD Critical')
        items = self._nvd_query('CRITICAL', self.days)
        time.sleep(NVD_PAUSE_SEC)                  # respect the public limit (5 req / 30 s)
        self.progress('NVD High')
        items += self._nvd_query('HIGH', min(self.days, 3))
        return items

    def epss(self, cves):
        """Fetch EPSS in batches of 100 -> {cve: probability}."""
        out = {}
        cves = [c for c in dict.fromkeys(cves) if c]
        for i in range(0, len(cves), 100):
            self.progress('EPSS')
            try:
                d = get_json(URLS['epss'].format(cves=','.join(cves[i:i + 100])), 30)
                for row in d.get('data', []):
                    out[row.get('cve', '')] = float(row.get('epss', 0))
            except Exception as e:
                log('epss: {}'.format(e))
        return out

    def cisco(self):
        self.progress('Cisco PSIRT')
        lst = get_json(URLS['cisco'], 30)
        cutoff = (dt.datetime.now() - dt.timedelta(days=max(self.days, 45))).strftime('%Y-%m-%d')
        items = []
        for a in (lst if isinstance(lst, list) else []):
            date = parse_date(a.get('lastPublished') or a.get('firstPublished'))
            if date < cutoff:
                continue
            cves = [c.strip().upper() for c in str(a.get('cve') or '').split(',') if c.strip().upper().startswith('CVE-')]
            title = clean(a.get('title', ''), 140)
            desc = clean(a.get('summary') or '', 300)
            if cves:
                desc = ('CVEs: ' + ', '.join(cves[:6]) + (' ...' if len(cves) > 6 else '') + '. ' + desc).strip()
            it = new_item('CISCO', a.get('identifier') or (cves[0] if cves else title[:40]), title, 'Cisco', '',
                          platform_of('Cisco', title, (), (), desc), norm_sev(a.get('severity')), None, date, a.get('url', ''), desc)
            if len(cves) == 1:
                it['cve'] = cves[0]
            items.append(it)
        return items[:40]

    def pan(self):
        self.progress('Palo Alto Networks')
        xml = http_get(URLS['pan'], 30, 'application/rss+xml, application/xml, */*')
        root = ET.fromstring(xml.encode('utf-8'))
        cutoff = (dt.datetime.now() - dt.timedelta(days=max(self.days, 45))).strftime('%Y-%m-%d')
        items, enriched = [], 0
        for it in root.iter('item'):
            title = clean(it.findtext('title') or '', 160)
            link = (it.findtext('link') or '').strip()
            date = parse_date(it.findtext('pubDate'))
            if date and date < cutoff:
                continue
            ident = link.rstrip('/').rsplit('/', 1)[-1] or cve_in(title)
            m = re.search(r'Severity:\s*([A-Za-z]+)', title)
            sev = norm_sev(m.group(1)) if m else 'UNKNOWN'
            score, products, desc = None, [], ''
            if ident and enriched < 10:            # CVSS and products from the CVE JSON record (cached)
                self.progress('Palo Alto {}'.format(ident))
                info = self.enrich('PAN:' + ident, URLS['pan_json'].format(id=ident))
                enriched += 1
                if info['sev'] != 'UNKNOWN':
                    sev, score = info['sev'], info['score']
                products, desc = info.get('products', []), clean(info.get('desc', ''), 400)
            name = re.sub(r'^(CVE-\d{4}-\d+|PAN-SA-\d{4}-\d+)\s*', '', title).strip() or title
            name = re.sub(r'\s*\(Severity:[^)]*\)\s*$', '', name)
            items.append(new_item('PAN', ident, name, 'Palo Alto Networks', ', '.join(products[:3])[:100], 'Network device',
                                  sev, score, date, link, desc))
        return items[:30]

    def csaf(self, ident, ver):
        """Siemens CSAF document -> max CVSS severity / score and CVE list (cached per advisory version)."""
        key = 'SSA:{}:{}'.format(ident, ver)
        if key in self.cache:
            return self.cache[key]
        info = {'sev': 'UNKNOWN', 'score': None, 'cves': [], 't': dt.datetime.now().strftime('%Y-%m-%d')}
        try:
            d = get_json(URLS['siemens_csaf'].format(id=ident.lower()), 30)
            for v in d.get('vulnerabilities', []) or []:
                if v.get('cve'):
                    info['cves'].append(str(v['cve']))
                for sc in v.get('scores', []) or []:
                    for k in ('cvss_v4', 'cvss_v3'):
                        base = (sc.get(k) or {}).get('baseScore')
                        if base is not None and (info['score'] is None or float(base) > info['score']):
                            info['score'] = float(base)
            if info['score'] is not None:
                info['sev'] = sev_from_score(info['score'])
            self.cache[key] = info
            self.cache_dirty = True
        except Exception as e:
            log('csaf {}: {}'.format(ident, e))
        return info

    def siemens(self):
        self.progress('Siemens ProductCERT')
        xml = http_get(URLS['siemens'], 60, 'application/atom+xml, application/xml, */*')
        root = ET.fromstring(xml.encode('utf-8'))
        ns = {'a': 'http://www.w3.org/2005/Atom'}
        cutoff = (dt.datetime.now() - dt.timedelta(days=max(self.days, 45))).strftime('%Y-%m-%d')
        items, enriched = [], 0
        for e in root.findall('a:entry', ns):
            title = clean(e.findtext('a:title', '', ns), 200)
            m = re.match(r'(SSA-\d+)\s+V([\d.]+)\s+\(Last Update:\s*([\d-]+)\):\s*(.*)', title)
            if not m:
                continue
            ident, ver, date, name = m.group(1), m.group(2), parse_date(m.group(3)), m.group(4).strip()
            if date < cutoff:
                continue
            link = next((l.get('href') for l in e.findall('a:link', ns) if l.get('href')), URLS['siemens_page'])
            desc = clean(e.findtext('a:summary', '', ns), 400)
            sev, score, cves = 'UNKNOWN', None, []
            if enriched < 15:                      # CVSS from the CSAF document (cached per version)
                self.progress('Siemens {}'.format(ident))
                info = self.csaf(ident, ver)
                enriched += 1
                sev, score, cves = info['sev'], info['score'], info.get('cves', [])
            it = new_item('SIEMENS', ident, name, 'Siemens', '', 'Device / OT firmware', sev, score, date, link,
                          (('CVEs: ' + ', '.join(cves[:6]) + (' ...' if len(cves) > 6 else '') + '. ') if cves else '') + desc)
            if len(cves) == 1:
                it['cve'] = cves[0]
            items.append(it)
            if len(items) >= 30:
                break
        return items

    def ics_doc(self, path, changed):
        """One CISA ICS advisory (CSAF JSON from CISA's GitHub repository), cached per file version."""
        key = 'ICS:{}:{}'.format(path, changed)
        if key in self.cache:
            return self.cache[key]
        info = None
        try:
            d = get_json(URLS['ics_raw'].format(path=path), 30)
            doc = d.get('document', {}) or {}
            tr = doc.get('tracking', {}) or {}
            tree = d.get('product_tree', {}) or {}
            vendor, products = '', []
            for b in tree.get('branches', []) or []:
                if b.get('category') == 'vendor' or not vendor:
                    vendor = vendor or str(b.get('name', ''))
                for pb in b.get('branches', []) or []:
                    if pb.get('name') and str(pb['name']) not in products:
                        products.append(str(pb['name']))
            score, sev, cves = None, 'UNKNOWN', []
            for v in d.get('vulnerabilities', []) or []:
                if v.get('cve'):
                    cves.append(str(v['cve']))
                for sc in v.get('scores', []) or []:
                    for k in ('cvss_v4', 'cvss_v3'):
                        base = (sc.get(k) or {}).get('baseScore')
                        if base is not None and (score is None or float(base) > score):
                            score = float(base)
                            sev = norm_sev((sc.get(k) or {}).get('baseSeverity')) if (sc.get(k) or {}).get('baseSeverity') else sev_from_score(score)
            summary = ''
            for note in doc.get('notes', []) or []:
                if note.get('category') == 'summary' or 'Risk' in str(note.get('title', '')):
                    summary = clean(note.get('text', ''), 300)
                    if summary:
                        break
            url = next((r.get('url') for r in doc.get('references', []) or [] if 'cisa.gov/news-events' in str(r.get('url', ''))),
                       URLS['ics_raw'].format(path=path))
            info = {'id': str(tr.get('id') or path.rsplit('/', 1)[-1].replace('.json', '').upper()), 'title': clean(doc.get('title', ''), 140),
                    'vendor': vendor, 'products': products[:3], 'sev': sev, 'score': score, 'cves': cves, 'summary': summary,
                    'date': parse_date(tr.get('current_release_date') or tr.get('initial_release_date')) or changed, 'url': url,
                    't': dt.datetime.now().strftime('%Y-%m-%d')}
            self.cache[key] = info
            self.cache_dirty = True
        except Exception as e:
            log('ics {}: {}'.format(path, e))
        return info

    def ics(self):
        self.progress('CISA ICS advisories')
        text = http_get(URLS['ics_changes'], 60, 'text/csv, text/plain, */*')
        cutoff = (dt.datetime.now() - dt.timedelta(days=max(self.days, 45))).strftime('%Y-%m-%d')
        rows, seen = [], set()
        for line in text.splitlines():                       # newest first: "2026/icsa-26-335-01.json","2026-12-01T06:00:00Z"
            m = re.match(r'"([^"]+\.json)","([^"]+)"', line.strip())
            if not m or m.group(1) in seen:
                continue
            changed = parse_date(m.group(2))
            if changed < cutoff:
                break
            seen.add(m.group(1))
            rows.append((m.group(1), changed))
            if len(rows) >= 25:
                break
        items = []
        for i, (path, changed) in enumerate(rows):
            self.progress('CISA ICS {}/{}'.format(i + 1, len(rows)))
            info = self.ics_doc(path, changed)
            if not info:
                continue
            platform = platform_of(info['vendor'], ' '.join(info['products']), (), (), info['title'])
            if platform == 'Software' or platform.startswith('App ('):
                platform = 'Device / OT firmware'
            desc = (('CVEs: ' + ', '.join(info['cves'][:6]) + (' ...' if len(info['cves']) > 6 else '') + '. ') if info['cves'] else '') + info['summary']
            x = new_item('ICS', info['id'], info['title'], info['vendor'], ', '.join(info['products'])[:100], platform, info['sev'],
                         info['score'], info['date'], info['url'], desc)
            if len(info['cves']) == 1:
                x['cve'] = info['cves'][0]
            items.append(x)
        return items

    def msrc(self):
        self.progress('MSRC')
        lst = get_json(URLS['msrc_updates'], 30).get('value', [])
        cutoff = (dt.datetime.now() - dt.timedelta(days=45)).strftime('%Y-%m-%d')
        docs = sorted([u for u in lst if (u.get('InitialReleaseDate') or '')[:10] >= cutoff],
                      key=lambda u: u.get('CurrentReleaseDate', ''), reverse=True)[:3]
        items = []
        for u in docs:
            self.progress('MSRC ' + str(u.get('ID')))
            d = get_json(u['CvrfUrl'], 120)
            names = {p.get('ProductID'): p.get('Value', '') for p in d.get('ProductTree', {}).get('FullProductName', [])}
            doc_date = parse_date(u.get('InitialReleaseDate'))
            for v in d.get('Vulnerability', []) or []:
                cve = v.get('CVE', '')
                title = (v.get('Title') or {}).get('Value', '') or cve
                sev = 'UNKNOWN'
                exploited = False
                impact = ''
                for t in v.get('Threats', []) or []:
                    val = (t.get('Description') or {}).get('Value', '')
                    if t.get('Type') == 3 and SEV_RANK.get(norm_sev(val), 0) > SEV_RANK.get(sev, 0):
                        sev = norm_sev(val)
                    elif t.get('Type') == 1 and 'Exploited:Yes' in val:
                        exploited = True
                    elif t.get('Type') == 0 and not impact:
                        impact = val
                score = None
                for s in v.get('CVSSScoreSets', []) or []:
                    try:
                        score = max(score or 0, float(s.get('BaseScore') or 0))
                    except (TypeError, ValueError):
                        pass
                pids = []
                for ps in v.get('ProductStatuses', []) or []:
                    if ps.get('Type') == 3:
                        pids += ps.get('ProductID', []) or []
                prods = [names.get(p, '') for p in pids]
                if prods and all(('azure linux' in p.lower() or 'cbl' in p.lower() or 'mariner' in p.lower()) for p in prods):
                    continue
                date = parse_date(v.get('ReleaseDate')) or ''
                if not date or date.startswith('0001'):
                    rh = v.get('RevisionHistory') or []
                    date = parse_date(rh[0].get('Date')) if rh else doc_date
                if date < self.since and sev != 'CRITICAL' and not exploited:
                    continue
                desc = ''
                for n in v.get('Notes', []) or []:
                    if n.get('Type') == 2 or (n.get('Title') or '') in ('Description', 'FAQ'):
                        desc = clean(n.get('Value', ''), 400)
                        if desc:
                            break
                it = new_item('MSRC', cve, title, 'Microsoft', ', '.join(dict.fromkeys(p for p in prods if p))[:120],
                              ms_platform(prods), sev, score, date, URLS['msrc_page'].format(cve=cve),
                              (impact + '. ' if impact else '') + desc, exploited)
                items.append(it)
        items.sort(key=lambda x: (x['exploited'], SEV_RANK[x['sev']], x['date']), reverse=True)
        return items[:80]

    def forti(self):
        self.progress('FortiGuard')
        xml = http_get(URLS['forti'], 30, 'application/rss+xml, application/xml, */*')
        root = ET.fromstring(xml.encode('utf-8'))
        cutoff = (dt.datetime.now() - dt.timedelta(days=max(self.days, 45))).strftime('%Y-%m-%d')
        items = []
        for it in root.iter('item'):
            title = (it.findtext('title') or '').strip()
            link = (it.findtext('link') or '').strip()
            date = parse_date(it.findtext('pubDate'))
            desc = clean(it.findtext('description') or '', 600)
            if date and date < cutoff:
                continue
            m = re.search(r'CVSS\s*v?3?\s*Score:\s*([\d.]+)', desc, re.I)
            score = float(m.group(1)) if m else None
            cve = cve_in(title) or cve_in(desc)
            pm = re.search(r'Forti[A-Za-z]+(?:\s[A-Z][A-Za-z]+)?', title + ' ' + desc)
            product = pm.group(0) if pm else ''
            name = re.sub(r'\s*-\s*CVE-\d{4}-\d+.*$', '', title).strip() or title
            items.append(new_item('FORTI', cve or (link.rsplit('/', 1)[-1]), name, 'Fortinet', product, 'FortiOS / Fortinet',
                                  sev_from_score(score), score, date, link, desc[:400]))
        return items[:50]

    def github(self):
        self.progress('GitHub')
        d = get_json(URLS['github'], 30)
        items = []
        for a in d:
            pub = parse_date(a.get('published_at'))
            if pub < self.since:
                continue
            vs = a.get('vulnerabilities') or []
            eco = ((vs[0].get('package') or {}).get('ecosystem') or '') if vs else ''
            pkg = ((vs[0].get('package') or {}).get('name') or '') if vs else ''
            score = (a.get('cvss') or {}).get('score')
            items.append(new_item('GH', a.get('cve_id') or a.get('ghsa_id', ''), clean(a.get('summary', ''), 120), eco, pkg,
                                  'Library ({})'.format(eco) if eco else platform_of('', pkg, (), (), a.get('summary', '')),
                                  norm_sev(a.get('severity')), score, pub, a.get('html_url', ''), clean(a.get('description', ''), 400)))
        return items

    def fetch_all(self):
        """Fetch every source in turn and return one list merged per CVE."""
        raw = []
        for name, fn in (('KEV', self.kev), ('NVD', self.nvd), ('MSRC', self.msrc), ('FORTI', self.forti), ('CISCO', self.cisco),
                         ('PAN', self.pan), ('SIEMENS', self.siemens), ('ICS', self.ics), ('GH', self.github)):
            try:
                raw += fn()
            except Exception as e:
                self.errors[name] = str(e)[:120]
                log('{}: {}\n{}'.format(name, e, traceback.format_exc(limit=2)))
        if self.cache_dirty:
            save_json_file(CACHE_FILE, self.cache)
            self.cache_dirty = False
        merged = merge_items(raw)
        try:
            ep = self.epss([x['cve'] for x in merged if x['cve'] and (x['exploited'] or x['sev'] in ('CRITICAL', 'HIGH'))][:300])
            for x in merged:
                if x['cve'] in ep:
                    x['epss'] = ep[x['cve']]
        except Exception as e:
            self.errors['EPSS'] = str(e)[:120]
        return merged


def ms_platform(prods):
    """Collapse MSRC product names into a short label such as 'Windows 11, Windows Server'."""
    fam = []
    for p in prods:
        pl = p.lower()
        f = ('Windows 11' if 'windows 11' in pl else 'Windows 10' if 'windows 10' in pl else 'Windows Server' if 'windows server' in pl
             else 'Office' if 'office' in pl or 'excel' in pl or 'word' in pl or 'outlook' in pl or 'powerpoint' in pl
             else 'SharePoint' if 'sharepoint' in pl else 'Exchange' if 'exchange' in pl else 'SQL Server' if 'sql server' in pl
             else 'Edge' if 'edge' in pl else '.NET / Visual Studio' if '.net' in pl or 'visual studio' in pl
             else 'Azure Linux' if 'azure linux' in pl or 'mariner' in pl else 'Azure' if 'azure' in pl else 'Dynamics' if 'dynamics' in pl else 'Copilot / M365' if 'copilot' in pl or '365' in pl
             else 'Windows' if 'windows' in pl else (p.split(' ')[0] if p else ''))
        if f and f not in fam:
            fam.append(f)
    if not fam:
        return 'Windows (Microsoft)'
    return ', '.join(fam[:3]) + (' …' if len(fam) > 3 else '')


def merge_items(raw):
    """Merge the same CVE into one row: max severity, OR of exploited, name / URL from the highest SRC_ORDER source."""
    by = OrderedDict()
    for it in raw:
        key = it['cve'] or (it['src'][0] + ':' + it['id'])
        if key not in by:
            by[key] = dict(it)
            by[key]['src'] = list(it['src'])
            continue
        m = by[key]
        prio_new = SRC_ORDER.index(it['src'][0]) if it['src'][0] in SRC_ORDER else 99
        prio_old = min(SRC_ORDER.index(s) for s in m['src'] if s in SRC_ORDER) if any(s in SRC_ORDER for s in m['src']) else 99
        if it['src'][0] not in m['src']:
            m['src'].append(it['src'][0])
        better = prio_new < prio_old
        for f in ('name', 'url', 'vendor', 'product', 'desc'):
            if (better and it[f]) or not m[f]:
                m[f] = it[f]
        if it['platform'] and (m['platform'] in ('Software', '') or m['platform'].startswith('App (') or (better and not it['platform'].startswith('App ('))):
            m['platform'] = it['platform']
        if SEV_RANK[it['sev']] > SEV_RANK[m['sev']]:
            m['sev'], m['score'] = it['sev'], it['score'] if it['score'] is not None else m['score']
        elif it['score'] is not None and (m['score'] is None or it['score'] > m['score']):
            m['score'] = it['score']
        m['exploited'] = m['exploited'] or it['exploited']
        for f in ('ransom', 'due'):
            if it.get(f) and not m.get(f):
                m[f] = it[f]
        if it['date'] and (not m['date'] or it['date'] > m['date']):
            m['date'] = it['date']                   # newest publication date
    out = list(by.values())
    out.sort(key=lambda x: (x['date'], x['exploited'], SEV_RANK[x['sev']]), reverse=True)
    return out


def item_key(x):
    return x['cve'] or (x['src'][0] + ':' + x['id'])


VIEWS = ['all', 'kev', 'crit', 'high', 'win', 'netot', 'vendors']


def view_items(items, view):
    if view == 'kev':
        sel = [x for x in items if x['exploited']]
    elif view == 'crit':
        sel = [x for x in items if x['sev'] == 'CRITICAL']
    elif view == 'high':
        sel = [x for x in items if x['sev'] == 'HIGH']
    elif view == 'win':
        sel = [x for x in items if 'MSRC' in x['src'] or x['platform'].startswith('Windows')]
    elif view == 'netot':
        sel = [x for x in items if x['platform'].startswith(NETOT_PREFIXES) or 'ICS' in x['src'] or 'SIEMENS' in x['src']]
    elif view == 'vendors':
        sel = [x for x in items if any(src in VENDOR_SRCS for src in x['src'])]
    else:
        sel = list(items)
    if view != 'all':
        sel.sort(key=lambda x: (x['exploited'], SEV_RANK[x['sev']], x['date']), reverse=True)
    return sel


# ---- reports / notifications / state ----------------------------------------------------------------
def fmt_row(x):
    name = x['name'] or x['id']
    return [SEV_SHORT[x['sev']], x['date'][5:] if x['date'] else '', x['id'], name, x['platform']]


def write_reports(items, days, errors):
    """Write latest_report.md / .csv / .json."""
    ensure_dir()
    now = dt.datetime.now().strftime('%Y-%m-%d %H:%M')
    kev = view_items(items, 'kev')
    crit = view_items(items, 'crit')
    high = view_items(items, 'high')
    lines = ['# Vuln Watch - latest vulnerabilities ({})'.format(now), '',
             'Last {} days: actively exploited (KEV) {} / Critical {} / High {} / total {} items'.format(days, len(kev), len(crit), len(high), len(items)),
             'Sources: CISA KEV, CVE.org, NVD, Microsoft MSRC, Fortinet PSIRT, Cisco PSIRT, Palo Alto Networks, Siemens ProductCERT, CISA ICS, GitHub Advisories, EPSS (FIRST)', '']
    if errors:
        lines += ['> Failed sources: ' + ', '.join('{} ({})'.format(k, v) for k, v in errors.items()), '']

    def table(title, rows, limit=40):
        out = ['## ' + title, '', '| Level | Date | ID | Name | OS / Platform | Score | EPSS | Src |', '|---|---|---|---|---|---|---|---|']
        for x in rows[:limit]:
            r = fmt_row(x)
            flag = ' **[exploited]**' if x['exploited'] else ''
            out.append('| {} | {} | [{}]({}) | {}{} | {} | {} | {} | {} |'.format(
                x['sev'], x['date'], r[2], x['url'], r[3].replace('|', '/'), flag, x['platform'],
                '' if x['score'] is None else x['score'], '' if x['epss'] is None else '{:.0%}'.format(x['epss']), '+'.join(x['src'])))
        if not rows:
            out.append('| – | | | (none) | | | | |')
        return out + ['']

    lines += table('1. Actively exploited (CISA KEV, MSRC exploited)', kev)
    lines += table('2. Critical (last {} days)'.format(days), crit)
    lines += table('3. High (last {} days)'.format(days), high, limit=30)
    lines += table('4. Windows / Microsoft', view_items(items, 'win'), limit=30)
    lines += table('5. Network / OT (firewalls, VPN, routers, hypervisors, PLC / HMI / SCADA)', view_items(items, 'netot'), limit=30)
    lines += table('6. Vendor advisories (Fortinet, Cisco, Palo Alto Networks, Siemens, CISA ICS)', view_items(items, 'vendors'), limit=40)
    lines += ['## How to read', '',
              '- **Exploited (KEV)** comes first: if the product is in use, fix within the KEV due date (72 h if internet-facing).',
              '- Suggested fix targets: Critical 14 days, High 30 days, Medium 90 days. EPSS of 10% or more raises the item one level.',
              '- Level = CVSS v3/v4 base severity (CRITICAL 9.0+ / HIGH 7.0+ / MEDIUM 4.0+ / LOW); Microsoft Critical / Important mapped the same way.', '']
    with open(REPORT_MD, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
    with open(REPORT_CSV, 'w', encoding='utf-8-sig', newline='') as f:
        w = csv.writer(f)
        w.writerow(['level', 'date', 'id', 'name', 'os_platform', 'vendor', 'product', 'score', 'epss', 'exploited', 'ransomware', 'due', 'sources', 'url', 'description'])
        for x in items:
            w.writerow([x['sev'], x['date'], x['id'], x['name'], x['platform'], x['vendor'], x['product'],
                        '' if x['score'] is None else x['score'], '' if x['epss'] is None else round(x['epss'], 4),
                        'yes' if x['exploited'] else '', x['ransom'], x['due'], '+'.join(x['src']), x['url'], x['desc']])
    save_json_file(REPORT_JSON, {'generated': now, 'days': days, 'errors': errors, 'items': items})


def run_console(args):
    """--report / --json: fetch without the GUI, print the list and write the report files."""
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass
    f = Fetcher(args.days, progress=lambda s: (None if args.json else print('  fetching ' + s + ' ...', file=sys.stderr)))
    items = f.fetch_all()
    write_reports(items, args.days, f.errors)
    if args.json:
        print(json.dumps({'generated': dt.datetime.now().isoformat(timespec='seconds'), 'days': args.days, 'errors': f.errors, 'items': items}, ensure_ascii=False, indent=1))
        return 0
    def show(title, rows, limit=40):
        print('\n' + title + ' (' + str(len(rows)) + ')')
        print('-' * 118)
        print('{:<5} {:<6} {:<19} {:<52} {:<22} {:>5} {:>5}'.format('LEVEL', 'DATE', 'ID', 'NAME', 'OS / PLATFORM', 'SCORE', 'EPSS'))
        for x in rows[:limit]:
            r = fmt_row(x)
            name = r[3][:50] + ('*' if x['exploited'] else '')
            print('{:<5} {:<6} {:<19} {:<52} {:<22} {:>5} {:>5}'.format(r[0], r[1], r[2][:19], name, x['platform'][:22],
                  '' if x['score'] is None else x['score'], '' if x['epss'] is None else '{:.0%}'.format(x['epss'])))
        if not rows:
            print('  (none)')
    print('Vuln Watch {}  —  last {} days  —  {} items  (* = actively exploited)'.format(dt.datetime.now().strftime('%Y-%m-%d %H:%M'), args.days, len(items)))
    if f.errors:
        print('failed: ' + ', '.join('{} ({})'.format(k, v) for k, v in f.errors.items()))
    show('1. ACTIVELY EXPLOITED (CISA KEV / MSRC)', view_items(items, 'kev'))
    show('2. CRITICAL', view_items(items, 'crit'))
    show('3. HIGH', view_items(items, 'high'), limit=25)
    show('4. WINDOWS / MICROSOFT', view_items(items, 'win'), limit=25)
    show('5. NETWORK / OT', view_items(items, 'netot'), limit=25)
    show('6. VENDOR ADVISORIES (Fortinet, Cisco, Palo Alto Networks, Siemens, CISA ICS)', view_items(items, 'vendors'), limit=30)
    print('\nreport: {}\n        {}'.format(REPORT_MD, REPORT_CSV))
    return 0


def toast(title, lines):
    """Windows toast notification via PowerShell (WinRT) so no extra module is needed. Failures are ignored."""
    try:
        def esc(s):
            return (s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;'))
        body = '\n'.join(lines[:3])
        xml = ('<toast duration="long"><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text></binding></visual></toast>'
               .format(esc(title), esc(body)))
        ps = ("[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null;"
              "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null;"
              "$x = New-Object Windows.Data.Xml.Dom.XmlDocument; $x.LoadXml(@'\n" + xml + "\n'@);"
              "$id = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe';"
              "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id).Show((New-Object Windows.UI.Notifications.ToastNotification $x))")
        enc = base64.b64encode(ps.encode('utf-16-le')).decode('ascii')
        subprocess.Popen(['powershell.exe', '-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-EncodedCommand', enc],
                         creationflags=0x08000000, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception as e:
        log('toast: {}'.format(e))


def load_state():
    return load_json_file(STATE_FILE, {'seen': [], 'first_done': False})


def detect_new(items, state):
    """Return KEV / Critical items that are new since the last run and update the seen list (first run: all seen, no toast)."""
    seen = set(state.get('seen', []))
    serious = [x for x in items if x['exploited'] or x['sev'] == 'CRITICAL']
    new = [] if not state.get('first_done') else [x for x in serious if item_key(x) not in seen]
    keep = set(item_key(x) for x in items) | seen
    state['seen'] = sorted(keep)[-3000:]
    state['first_done'] = True
    return new


# ---- GUI (tkinter) ----------------------------------------------------------------------------
BG, BG2, BORDER = '#1C1D22', '#22232A', '#3A3C44'
ROW_HOVER, ROW_SEL = '#2B2D36', '#2F3A52'
FG, MUTED, DIM, HEAD, NEW_FG = '#E6E8EC', '#A9B0BC', '#7F8694', '#9AA0AA', '#7CC4FF'
SEV_COLOR = {'CRITICAL': ('#E5484D', 'white'), 'HIGH': ('#F76B15', 'white'), 'MEDIUM': ('#E8C547', '#1C1D22'),
             'LOW': ('#46A758', 'white'), 'UNKNOWN': ('#4A4D57', '#E6E8EC')}
ROWS_VISIBLE = 15
WIDTH = 700            # default widget width (px); the window is resizable and the size is remembered
MIN_W, MIN_H = 460, 280
BASE_COLS = {'sev': 54, 'date': 48, 'id': 132, 'os': 160}      # default column widths at scale 1.0 (px); Name = the rest
COL_MIN = {'sev': 40, 'date': 30, 'id': 40, 'name': 80, 'os': 40}   # smallest width a column can be dragged to (px)
SCALE_MIN, SCALE_MAX = 0.8, 1.6


def resource(name):
    base = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, name)


def work_area():
    """Work area without the taskbar (left, top, right, bottom)."""
    try:
        r = ctypes.wintypes.RECT()
        ctypes.windll.user32.SystemParametersInfoW(0x30, 0, ctypes.byref(r), 0)
        return r.left, r.top, r.right, r.bottom
    except Exception:
        return 0, 0, 1920, 1040


class Widget:
    def __init__(self, args):
        import tkinter as tk
        from tkinter import ttk
        self.tk, self.ttk = tk, ttk
        self.args = args
        self.state = load_state()
        self.items, self.errors, self.view, self.selected = [], {}, 'all', None
        self.new_keys, self.rows = set(), []
        self.fetching, self.next_at, self.progress_text, self.done_at = False, time.time() + 2, '', ''
        self.queue = []
        self.lock = threading.Lock()
        self.drag, self.rs, self.cd, self.relayout_job = None, None, None, None
        self.handles, self.cells, self.dividers, self.list_px = [], [], {}, WIDTH - 24 - 16
        pos = load_json_file(POS_FILE, None) or {}
        try:
            self.scale = min(SCALE_MAX, max(SCALE_MIN, float(pos.get('Scale', 1.0))))
        except Exception:
            self.scale = 1.0
        self.base_cols = dict(BASE_COLS)                                   # column widths at scale 1.0 (user-adjustable)
        for k, v in (pos.get('Cols') or {}).items():
            if k in BASE_COLS and isinstance(v, (int, float)) and COL_MIN[k] <= v <= 900:
                self.base_cols[k] = int(v)
        root = tk.Tk()
        self.root = root
        root.title(APP_NAME)
        root.overrideredirect(True)
        root.attributes('-topmost', True)
        try:
            root.attributes('-alpha', 0.97)
            root.iconbitmap(resource('vuln-shield.ico'))
        except Exception:
            pass
        root.configure(bg=BORDER)
        self.apply_fonts()
        self.build()
        self.build_handles()
        self.place()
        root.bind_all('<MouseWheel>', self.on_wheel)
        root.after(250, self.poll)

    # --- build the window ---
    def t(self, key, **kw):
        return L[key].format(**kw)

    def apply_fonts(self):
        """Fonts, row height and column widths for the current text scale (Ctrl + wheel)."""
        fam, sc = 'Segoe UI', self.scale
        self.px = lambda n: max(1, int(round(n * sc)))
        self.f_head = (fam, self.px(9))
        self.f_row = (fam, self.px(9))
        self.f_small = (fam, self.px(8))
        self.f_bold = (fam, self.px(9), 'bold')
        self.row_h = self.px(24)
        self.col_px = {k: self.px(v) for k, v in self.base_cols.items()}

    def build(self):
        tk = self.tk
        self.main = tk.Frame(self.root, bg=BG)
        self.main.pack(fill='both', expand=True, padx=1, pady=1)
        head = tk.Frame(self.main, bg=BG)
        head.pack(fill='x', padx=12, pady=(8, 2))
        try:
            img = tk.PhotoImage(file=resource('vuln-shield-64.png')).subsample(3, 3)
            self.icon_img = img
            tk.Label(head, image=img, bg=BG).pack(side='left', padx=(0, 6))
        except Exception:
            pass
        self.title_lbl = tk.Label(head, text=self.t('title'), bg=BG, fg=HEAD, font=self.f_head)
        self.title_lbl.pack(side='left')
        self.close_lbl = tk.Label(head, text='\u2715', bg=BG, fg=HEAD, font=(self.f_head[0], self.px(11)), cursor='hand2')
        self.close_lbl.pack(side='right')
        self.close_lbl.bind('<Button-1>', lambda e: self.close())
        self.close_lbl.bind('<Enter>', lambda e: self.close_lbl.configure(fg='white'))
        self.close_lbl.bind('<Leave>', lambda e: self.close_lbl.configure(fg=HEAD))
        self.counts_lbl = tk.Label(self.main, text=self.t('loading'), bg=BG, fg=FG, font=(self.f_head[0], self.px(12), 'bold'), anchor='w')
        self.counts_lbl.pack(fill='x', padx=12)
        # filter bar
        fbar = tk.Frame(self.main, bg=BG)
        fbar.pack(fill='x', padx=12, pady=(4, 4))
        self.fbar = fbar
        self.filter_lbls = {}
        for v in VIEWS:
            lb = tk.Label(fbar, text=self.t(v), bg=BG, fg=DIM, font=self.f_row, cursor='hand2', padx=6)
            lb.pack(side='left')
            lb.bind('<Button-1>', lambda e, vv=v: self.set_view(vv))
            self.filter_lbls[v] = lb
        # status line + detail pane (packed at the bottom first: when the window shrinks the list shrinks, not these)
        self.status_lbl = tk.Label(self.main, text=self.t('loading'), bg=BG, fg=DIM, font=self.f_small, anchor='w')
        self.status_lbl.pack(side='bottom', fill='x', padx=12, pady=(2, 8))
        self.detail_lbl = tk.Label(self.main, text=self.t('hint'), bg=BG, fg=MUTED, font=self.f_small, justify='left', anchor='nw',
                                   wraplength=self.list_px + 12, height=4)
        self.detail_lbl.pack(side='bottom', fill='x', padx=12, pady=(6, 0))
        # list (Canvas + Frame for scrolling) - fills whatever space the window gives it
        box = tk.Frame(self.main, bg=BG2)
        box.pack(fill='both', expand=True, padx=12)
        hdr = tk.Frame(box, bg=BG2)
        hdr.pack(fill='x')
        cur_w = self.root.winfo_width()                                   # on a rebuild keep the current window width
        self.list_px = (cur_w if cur_w > MIN_W else WIDTH) - 24 - 16      # list width without padding and scrollbar
        self.col_px['name'] = max(COL_MIN['name'], self.list_px - sum(self.col_px.values()))
        self.cells = []
        for key in ('sev', 'date', 'id', 'name', 'os'):
            self.cell(hdr, self.t('col_' + key), key, DIM, BG2, self.f_small, self.px(20))
        self.hdr = hdr
        self.dividers = {}
        for key in ('sev', 'date', 'id', 'name'):                          # a drag handle after each column but the last
            div = tk.Frame(hdr, bg=BG2, cursor='sb_h_double_arrow')
            line = tk.Frame(div, bg=BORDER, width=1)
            line.place(relx=0.5, rely=0.2, relheight=0.6)
            for w in (div, line):
                w.bind('<ButtonPress-1>', lambda e, k=key: self.col_start(e, k))
                w.bind('<B1-Motion>', self.col_move)
                w.bind('<ButtonRelease-1>', self.col_end)
                w.bind('<Double-Button-1>', lambda e, k=key: self.col_reset(k))
            self.dividers[key] = div
        self.place_dividers()
        self.canvas = tk.Canvas(box, bg=BG2, highlightthickness=0, height=ROWS_VISIBLE * self.row_h, width=self.list_px)
        self.canvas.pack(side='left', fill='both', expand=True)
        style = self.ttk.Style()
        try:
            style.theme_use('clam')
        except Exception:
            pass
        style.configure('VW.Vertical.TScrollbar', background='#3A3C44', troughcolor=BG2, bordercolor=BG2, arrowcolor=MUTED, relief='flat')
        self.sb = self.ttk.Scrollbar(box, orient='vertical', command=self.canvas.yview, style='VW.Vertical.TScrollbar')
        self.sb.pack(side='right', fill='y')
        self.canvas.configure(yscrollcommand=self.sb.set)
        self.inner = tk.Frame(self.canvas, bg=BG2)
        self.inner_id = self.canvas.create_window((0, 0), window=self.inner, anchor='nw')
        self.inner.bind('<Configure>', lambda e: self.canvas.configure(scrollregion=self.canvas.bbox('all')))
        self.canvas.bind('<Configure>', self.on_canvas_resize)
        for w in (self.main, head, self.title_lbl, self.counts_lbl, fbar, self.detail_lbl, self.status_lbl, hdr):
            w.bind('<ButtonPress-1>', self.drag_start)
            w.bind('<B1-Motion>', self.drag_move)
            w.bind('<ButtonRelease-1>', self.drag_end)
            w.bind('<Double-Button-1>', lambda e: self.refresh())
            w.bind('<Button-3>', self.show_menu)
        self.canvas.bind('<Button-3>', self.show_menu)
        self.build_menu()
        self.set_view(self.view)

    # --- resizing (the window has no native frame, so grip + edge handles do the job) ---
    def build_handles(self):
        tk = self.tk
        right = tk.Frame(self.root, bg=BG, width=6, cursor='sb_h_double_arrow')
        right.place(relx=1.0, rely=0.0, x=-1, y=1, anchor='ne', relheight=1.0, height=-2)
        bottom = tk.Frame(self.root, bg=BG, height=6, cursor='sb_v_double_arrow')
        bottom.place(relx=0.0, rely=1.0, x=1, y=-1, anchor='sw', relwidth=1.0, width=-2)
        grip = tk.Label(self.root, text='\u25E2', bg=BG, fg=DIM, font=(self.f_head[0], self.px(9)), cursor='size_nw_se')
        grip.place(relx=1.0, rely=1.0, x=-2, y=-2, anchor='se')
        grip.bind('<Enter>', lambda e: grip.configure(fg=HEAD))
        grip.bind('<Leave>', lambda e: grip.configure(fg=DIM))
        self.handles = [right, bottom, grip]
        for w, mode in ((right, 'w'), (bottom, 'h'), (grip, 'wh')):
            w.bind('<ButtonPress-1>', lambda e, m=mode: self.resize_start(e, m))
            w.bind('<B1-Motion>', self.resize_move)
            w.bind('<ButtonRelease-1>', self.resize_end)

    def min_size(self):
        return max(MIN_W, self.fbar.winfo_reqwidth() + 26), MIN_H

    def ensure_min(self):
        """Grow the window if it is smaller than the filter bar needs (e.g. after a text-scale change)."""
        self.root.update_idletasks()
        mw, mh = self.min_size()
        w, h = self.root.winfo_width(), self.root.winfo_height()
        if w < mw or h < mh:
            l, t, r, b = work_area()
            self.root.geometry('{}x{}'.format(min(max(mw, w), r - l), min(max(mh, h), b - t)))

    def resize_start(self, e, mode):
        self.rs = (mode, e.x_root, e.y_root, self.root.winfo_width(), self.root.winfo_height())

    def resize_move(self, e):
        if not self.rs:
            return
        mode, x0, y0, w0, h0 = self.rs
        l, t, r, b = work_area()
        min_w, min_h = self.min_size()
        w = min(max(min_w, w0 + e.x_root - x0), max(min_w, r - self.root.winfo_x())) if 'w' in mode else w0
        h = min(max(min_h, h0 + e.y_root - y0), max(min_h, b - self.root.winfo_y())) if 'h' in mode else h0
        self.root.geometry('{}x{}'.format(w, h))

    def resize_end(self, e):
        if self.rs:
            self.rs = None
            self.save_pos()

    def on_canvas_resize(self, e):
        self.canvas.itemconfigure(self.inner_id, width=e.width)
        self.list_px = e.width
        if self.relayout_job:
            self.root.after_cancel(self.relayout_job)
        self.relayout_job = self.root.after(60, self.relayout)

    def relayout(self, rows=True):
        """Apply the column widths (Name gets whatever is left), move the dividers, re-wrap the detail text."""
        self.relayout_job = None
        self.col_px['name'] = max(COL_MIN['name'], self.list_px - sum(v for k, v in self.col_px.items() if k != 'name'))
        for f, key in (self.cells if rows else self.cells[:5]):
            try:
                f.configure(width=self.col_px[key] - getattr(f, 'vw_adj', 0))
            except Exception:
                pass
        self.place_dividers()
        try:
            self.detail_lbl.configure(wraplength=max(200, self.root.winfo_width() - 28))
        except Exception:
            pass

    def place_dividers(self):
        x = 0
        for key in ('sev', 'date', 'id', 'name'):
            x += self.col_px[key]
            self.dividers[key].place(x=x - 3, y=0, width=6, relheight=1.0)

    # --- column width drag (header dividers) ---
    def col_start(self, e, key):
        self.cd = (key, e.x_root, dict(self.col_px))

    def col_move(self, e):
        if not self.cd:
            return
        key, x0, start = self.cd
        dx = e.x_root - x0
        fixed = [k for k in ('sev', 'date', 'id', 'os') if k != key]
        if key == 'name':                                                 # divider between Name and OS: moves the OS width
            key, dx, fixed = 'os', -dx, ['sev', 'date', 'id']
        room = self.list_px - sum(start[k] for k in fixed) - COL_MIN['name']   # keep Name at least its minimum
        self.col_px[key] = max(COL_MIN[key], min(start[key] + dx, max(COL_MIN[key], room)))
        self.base_cols[key] = max(1, int(round(self.col_px[key] / self.scale)))
        self.relayout(rows=False)                                        # header follows the mouse at once ...
        if self.relayout_job:
            self.root.after_cancel(self.relayout_job)
        self.relayout_job = self.root.after(40, self.relayout)           # ... the rows a moment later

    def col_end(self, e):
        if self.cd:
            self.cd = None
            self.relayout()
            self.save_pos()

    def col_reset(self, key):
        key = 'os' if key == 'name' else key
        self.base_cols[key] = BASE_COLS[key]
        self.col_px[key] = self.px(BASE_COLS[key])
        self.relayout()
        self.save_pos()

    def rebuild(self):
        """Rebuild the panel at the current text scale, keeping the data, view and window size."""
        for w in [self.main] + self.handles:
            w.destroy()
        self.rows, self.handles, self.cells, self.selected = [], [], [], None
        self.apply_fonts()
        self.build()
        self.build_handles()
        if self.items:
            self.update_counts()
        self.update_status()
        self.ensure_min()

    def build_menu(self):
        tk = self.tk
        m = tk.Menu(self.root, tearoff=0, bg=BG2, fg=FG, activebackground=ROW_SEL, activeforeground='white', bd=0, font=self.f_row)
        m.add_command(label=self.t('refresh'), command=self.refresh)
        m.add_command(label=self.t('open'), command=self.open_selected)
        m.add_separator()
        for label, url in (('CISA KEV', URLS['kev_page']), ('NVD', 'https://nvd.nist.gov/vuln/search'), ('MSRC Update Guide', URLS['msrc_home']),
                           ('Fortinet PSIRT', URLS['forti_page']), ('Cisco PSIRT', URLS['cisco_page']), ('Palo Alto Networks', URLS['pan_page']),
                           ('Siemens ProductCERT', URLS['siemens_page']), ('CISA ICS advisories', URLS['ics_page']), ('GitHub Advisories', URLS['github_page'])):
            m.add_command(label='Open ' + label, command=lambda u=url: webbrowser.open(u))
        m.add_separator()
        m.add_command(label=self.t('report'), command=self.write_report_now)
        m.add_command(label=self.t('folder'), command=lambda: os.startfile(DATA_DIR))
        m.add_separator()
        m.add_command(label=self.t('close'), command=self.close)
        self.menu = m

    def show_menu(self, e):
        try:
            self.menu.tk_popup(e.x_root, e.y_root)
        finally:
            self.menu.grab_release()

    # --- list rendering ---
    def set_view(self, v):
        self.view = v
        for key, lb in self.filter_lbls.items():
            lb.configure(fg='white' if key == v else DIM, font=self.f_bold if key == v else self.f_row)
        self.render()

    def render(self):
        tk = self.tk
        for r in self.rows:
            r.destroy()
        self.rows = []
        self.cells = self.cells[:5]                                        # keep the header cells only
        rows = view_items(self.items, self.view)[:120]
        counts = {v: len(view_items(self.items, v)) for v in VIEWS}
        for key, lb in self.filter_lbls.items():
            lb.configure(text='{} {}'.format(self.t(key), counts[key]) if self.items else self.t(key))
        if not rows:
            lb = tk.Label(self.inner, text=self.t('empty') if self.items else self.t('loading'), bg=BG2, fg=DIM, font=self.f_row, anchor='w', padx=6, pady=4)
            lb.pack(fill='x')
            self.rows.append(lb)
        for x in rows:
            self.rows.append(self.make_row(x))
        self.canvas.yview_moveto(0)
        self.canvas.update_idletasks()
        self.canvas.configure(scrollregion=self.canvas.bbox('all'))
        self.ensure_min()                                                 # filter labels widen once counts arrive

    def cell(self, parent, text, key, fg, bg, font, h=None):
        """Fixed pixel-width cell (overflowing text is clipped)."""
        tk = self.tk
        box = tk.Frame(parent, width=self.col_px[key], height=h or self.row_h, bg=bg)
        box.pack(side='left')
        box.pack_propagate(False)
        self.cells.append((box, key))
        lb = tk.Label(box, text=text, bg=bg, fg=fg, font=font, anchor='w', padx=4)
        lb.pack(side='left', fill='both', expand=True)
        return lb

    def make_row(self, x):
        tk = self.tk
        fr = tk.Frame(self.inner, bg=BG2)
        fr.pack(fill='x')
        fr.item = x
        bg, fg = SEV_COLOR[x['sev']]
        is_new = item_key(x) in self.new_keys
        r = fmt_row(x)
        cells = [('sev', r[0], fg, bg), ('date', r[1], MUTED, BG2), ('id', ('\u25CF ' if is_new else '') + r[2], NEW_FG if is_new else FG, BG2),
                 ('name', ('\u26A0 ' if x['exploited'] else '') + r[3], FG, BG2), ('os', r[4], MUTED, BG2)]
        for key, text, cfg, cbg in cells:
            lb = self.cell(fr, text, key, cfg, cbg, self.f_bold if key == 'sev' else self.f_row)
            if key == 'sev':
                lb.configure(anchor='center', padx=0)
                lb.master.configure(width=self.col_px['sev'] - 6, height=self.row_h - 4)
                lb.master.pack_configure(padx=(3, 3), pady=2)
                lb.master.vw_adj = 6
            lb.bind('<Button-1>', lambda e, it=x, f=fr: self.select(it, f))
            lb.bind('<Double-Button-1>', lambda e, it=x: webbrowser.open(it['url']) if it['url'] else None)
            lb.bind('<Button-3>', lambda e, it=x, f=fr: (self.select(it, f), self.show_menu(e)))
            if key != 'sev':
                lb.bind('<Enter>', lambda e, f=fr: self.row_bg(f, ROW_HOVER if f.item is not self.selected else ROW_SEL))
                lb.bind('<Leave>', lambda e, f=fr: self.row_bg(f, BG2 if f.item is not self.selected else ROW_SEL))
            else:
                lb.master.configure(bg=BG2)
        return fr

    def row_bg(self, fr, color):
        fr.configure(bg=color)
        for c in fr.winfo_children()[1:]:
            c.configure(bg=color)
            for lb in c.winfo_children():
                lb.configure(bg=color)

    def select(self, x, fr):
        self.selected = x
        for r in self.rows:
            if isinstance(r, self.tk.Frame):
                self.row_bg(r, ROW_SEL if r is fr else BG2)
        parts = [x['id']]
        if x['vendor'] or x['product']:
            parts.append((x['vendor'] + ' ' + x['product']).strip()[:60])
        parts.append(x['platform'])
        if x['score'] is not None:
            parts.append('{} {} ({})'.format(self.t('score'), x['score'], x['sev']))
        if x['epss'] is not None:
            parts.append('EPSS {:.0%}'.format(x['epss']))
        if x['exploited']:
            parts.append(self.t('exploited') + (' / ' + self.t('ransom') if str(x['ransom']).lower() == 'known' else ''))
        if x['due']:
            parts.append(self.t('due') + ' ' + x['due'])
        parts.append(self.t('src') + ': ' + '+'.join(x['src']))
        self.detail_lbl.configure(text=(x['name'] or x['id']) + '\n' + ' \u00B7 '.join(parts) + '\n' + x['desc'])

    def open_selected(self):
        if self.selected and self.selected['url']:
            webbrowser.open(self.selected['url'])

    def on_wheel(self, e):
        if e.state & 0x4:                                                 # Ctrl held: change the text size
            sc = round(min(SCALE_MAX, max(SCALE_MIN, self.scale + (0.1 if e.delta > 0 else -0.1))), 1)
            if sc != self.scale:
                self.scale = sc
                self.rebuild()
                self.save_pos()
            return
        try:
            self.canvas.yview_scroll(int(-e.delta / 120) * 3, 'units')
        except Exception:
            pass

    # --- fetching (background thread) ---
    def refresh(self):
        self.next_at = time.time()
        self.start_fetch()

    def start_fetch(self):
        if self.fetching:
            return
        self.fetching = True
        self.next_at = time.time() + self.args.cycle * 60
        threading.Thread(target=self.worker, daemon=True).start()

    def worker(self):
        f = Fetcher(self.args.days, progress=lambda s: self.post(('progress', s)))
        try:
            items = f.fetch_all()
            try:
                write_reports(items, self.args.days, f.errors)
            except Exception as e:
                log('report: {}'.format(e))
            self.post(('done', items, dict(f.errors)))
        except Exception as e:
            log('fetch: {}\n{}'.format(e, traceback.format_exc()))
            self.post(('done', [], {'fetch': str(e)[:100]}))

    def post(self, msg):
        with self.lock:
            self.queue.append(msg)

    def poll(self):
        with self.lock:
            msgs, self.queue = self.queue, []
        for m in msgs:
            if m[0] == 'progress':
                self.progress_text = m[1]
            elif m[0] == 'done':
                self.fetching = False
                self.done_at = dt.datetime.now().strftime('%H:%M')
                self.items, self.errors = m[1], m[2]
                new = detect_new(self.items, self.state)
                save_json_file(STATE_FILE, self.state)
                self.new_keys = set(item_key(x) for x in new)
                if new and not self.args.no_toast:
                    toast(self.t('toast_title', n=len(new)),
                          ['{} {} {}'.format(SEV_SHORT[x['sev']], x['id'], (x['name'] or '')[:60]) for x in new[:3]])
                self.update_counts()
                self.render()
        if not self.fetching and time.time() >= self.next_at:
            self.start_fetch()
        self.update_status()
        self.root.after(500, self.poll)

    def update_counts(self):
        c = {v: len(view_items(self.items, v)) for v in ('kev', 'crit', 'high')}
        txt = self.t('counts', k=c['kev'], c=c['crit'], h=c['high'], d=self.args.days)
        if self.new_keys:
            txt += '   \u25CF ' + self.t('new', n=len(self.new_keys))
        self.counts_lbl.configure(text=txt)

    def update_status(self):
        if self.fetching:
            s = self.t('updating') + '\u2026 ' + self.progress_text
        else:
            mins = max(0, int((self.next_at - time.time()) / 60))
            s = self.t('updated', t=self.done_at or '–') + ' · ' + self.t('next', m=mins)
            if self.errors:
                s += '  (' + self.t('nodata', s=', '.join(self.errors.keys())) + ')'
        self.status_lbl.configure(text=s)

    # --- placement / drag ---
    def place(self):
        self.root.update_idletasks()
        w, h = self.root.winfo_reqwidth(), self.root.winfo_reqheight()    # natural size (15 rows)
        l, t, r, b = work_area()
        pos = load_json_file(POS_FILE, None) or {}
        try:
            sw, sh = int(pos.get('Width', 0)), int(pos.get('Height', 0))
            if sw >= MIN_W and sh >= MIN_H:
                w, h = min(sw, r - l), min(sh, b - t)                     # remembered size, never bigger than the screen
        except Exception:
            pass
        x, y = r - w - 16, b - h - 16
        if l <= pos.get('Left', -1) < r - 40 and t <= pos.get('Top', -1) < b - 40:
            x, y = int(pos['Left']), int(pos['Top'])
        self.root.geometry('{}x{}+{}+{}'.format(w, h, max(l, x), max(t, y)))
        self.ensure_min()

    def save_pos(self):
        self.root.update_idletasks()                                      # apply a pending geometry change first
        save_json_file(POS_FILE, {'Left': self.root.winfo_x(), 'Top': self.root.winfo_y(),
                                  'Width': self.root.winfo_width(), 'Height': self.root.winfo_height(), 'Scale': self.scale,
                                  'Cols': dict(self.base_cols)})

    def drag_start(self, e):
        self.drag = (e.x_root - self.root.winfo_x(), e.y_root - self.root.winfo_y())

    def drag_move(self, e):
        if self.drag:
            self.root.geometry('+{}+{}'.format(e.x_root - self.drag[0], e.y_root - self.drag[1]))

    def drag_end(self, e):
        if self.drag:
            self.drag = None
            self.save_pos()

    # --- misc ---
    def write_report_now(self):
        if self.items:
            write_reports(self.items, self.args.days, self.errors)
        try:
            os.startfile(REPORT_MD)
        except Exception:
            pass

    def close(self):
        self.save_pos()
        self.root.destroy()

    def run(self):
        self.root.mainloop()


def main():
    ap = argparse.ArgumentParser(description='Vuln Watch — latest vulnerability announcements widget')
    ap.add_argument('--report', action='store_true', help='console list + latest_report.md/.csv, no GUI')
    ap.add_argument('--json', action='store_true', help='JSON to stdout, no GUI')
    ap.add_argument('--days', type=int, default=7, help='how many days count as recent (default 7)')
    ap.add_argument('--cycle', type=int, default=30, help='auto refresh interval in minutes (default 30)')
    ap.add_argument('--no-toast', action='store_true', help='no Windows toast notifications')
    args = ap.parse_args()
    ensure_dir()
    if args.report or args.json:
        if getattr(sys, 'frozen', False):           # windowed exe: write to the parent console
            try:
                if ctypes.windll.kernel32.AttachConsole(-1):
                    sys.stdout = open('CONOUT$', 'w', encoding='utf-8', buffering=1)
                    sys.stderr = sys.stdout
            except Exception:
                pass
        return run_console(args)
    try:
        ctypes.windll.kernel32.CreateMutexW(None, False, 'Local\\VulnWatchWidget')
        if ctypes.windll.kernel32.GetLastError() == 183:      # ERROR_ALREADY_EXISTS: already running
            return 0
    except Exception:
        pass
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    import ctypes.wintypes  # noqa: F401  (used by work_area)
    Widget(args).run()
    return 0


if __name__ == '__main__':
    sys.exit(main())
