"""Read publisher metadata only. Never load links or attachments from feed entries."""
import json, re, html, time
from pathlib import Path
from datetime import datetime,timezone
from email.utils import parsedate_to_datetime
from xml.etree import ElementTree as ET
from urllib.parse import urlsplit,urljoin,urlunsplit,parse_qsl,urlencode
from concurrent.futures import ThreadPoolExecutor
SOURCES=json.loads(Path('feeds.json').read_text())
def clean(s):
    return ' '.join(html.unescape(re.sub('<[^>]*>',' ',s or '')).split())
def stamp(s):
    try: d=datetime.fromisoformat(s.strip().replace('Z','+00:00'))
    except ValueError:
        try: d=parsedate_to_datetime(s)
        except (ValueError,TypeError):
            for fmt in ('%Y-%m-%d %H:%M:%S.%f','%d %b %Y','%B %d, %Y','%m/%d/%Y'):
                try: d=datetime.strptime(s,fmt);break
                except ValueError: continue
            else: raise ValueError('date')
    if not d.tzinfo:d=d.replace(tzinfo=timezone.utc)
    if not d.hour and not d.minute and not d.second and len(s)<=18:d=d.replace(hour=12)
    return d.astimezone(timezone.utc)
def entries(k,raw):
    if k in ('apple','adobe2','shadow2'):
        text=raw.decode('utf-8','replace')
        if k=='shadow2':
            for link,name,date in re.findall(r'<h4>\s*<a href="(/news/[^"]+)">(.{1,600}?)</a></h4>\s*<div class="the-date">([^<]+)',text):
                yield date,name,link,''
        else:
            for block in re.findall(r'<tr\b[^>]*>(.*?)</tr>',text,re.S|re.I):
                cells=re.findall(r'<td\b[^>]*>(.*?)</td>',block,re.S|re.I)
                if len(cells)<3:continue
                link=re.search(r'href="([^"]+)"',cells[0])
                if link:yield clean(cells[-1] if k=='apple' else cells[1]),cells[0],link[1],''
        return
    if b'<!ENTITY' in raw.upper() or b'<!DOCTYPE' in raw.upper():raise ValueError('doctype')
    root=ET.fromstring(raw)
    for node in root.findall('.//{*}item')+root.findall('.//{*}entry'):
        parts={child.tag.split('}')[-1]:child.attrib.get('href') or child.text or '' for child in node if child.attrib.get('rel','alternate')=='alternate'}
        yield (parts.get('pubDate') or parts.get('published') or parts.get('date') or parts.get('updated') or '',parts.get('title',''),parts.get('link',''),parts.get('description','')[:5000])
def parse(k,raw):
    name,domain,url,news=SOURCES[k]
    rows={}
    for date,title,link,body in entries(k,raw):
        try:
            if not link or len(link)>1800 or '\\' in link:continue
            u=urlsplit(urljoin(url,html.unescape(link)))
            if u.scheme not in ['http','https'] or u.username or u.password or u.port or not (u.hostname==domain or u.hostname.endswith('.'+domain)):continue
            args=[(k,v) for k,v in parse_qsl(u.query,keep_blank_values=True) if not k.lower().startswith(('utm_','fbclid','gclid'))]
            dest=urlunsplit(('https',u.hostname,u.path,urlencode(args),''))
            title=clean(title)[:320]
            dt=stamp(date)
            if not title or dt.timestamp()>time.time() or dt.timestamp()<time.time()-(180 if k=='adobe2' else 90)*86400:continue
            ids=sorted(set(re.findall(r'\bCVE-\d{4}-\d{4,12}\b',(' '.join([title,body,u.path])).upper())))[:50]
            row=[dt.isoformat(),title,dest,' '.join(ids)]
            if dest not in rows or rows[dest][0]<row[0]:rows[dest]=row
        except (TypeError,ValueError,AttributeError,OverflowError):continue
    return sorted(rows.values(),reverse=True)[:80 if k in ('ms','zdi') else 30]
def collect(get,output):
    def fetch(k):
        try:return parse(k,get(SOURCES[k][2],8000000))
        except Exception as e: print('Unavailable',k,type(e).__name__);return []
    old=json.loads(output.read_text()) if output.exists() else {}
    result={}
    with ThreadPoolExecutor(6) as pool:
        for key,rows in zip(SOURCES,pool.map(fetch,SOURCES)):
            if rows:result[key]=rows
            elif key in old:
                result[key]=[r for r in old[key] if stamp(r[0]).timestamp()>time.time()-(180 if key=='adobe2' else 90)*86400]
    output.parent.mkdir(exist_ok=True)
    output.write_text(json.dumps(result,ensure_ascii=False,indent=1)+'\n')
    print('Publisher feeds',sum(bool(v) for v in result.values()),'items',sum(map(len,result.values())))
    return {x[1] for rows in result.values() for x in rows}
