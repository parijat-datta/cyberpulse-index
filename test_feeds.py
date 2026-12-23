from feeds import *
from tempfile import TemporaryDirectory
today=datetime.now(timezone.utc).isoformat()
def item(link):
    return f'<item><title>Advisory CVE-2025-1234</title><link>{link}</link><pubDate>{today}</pubDate></item>'
xml=('<rss>'+''.join(item(x) for x in ['https://www.cisa.gov/one','https://www.cisa.gov/one?utm_source=x','https://www.cisa.gov.bad.invalid/one','https://u@www.cisa.gov/one','javascript:test'])+'</rss>').encode()
assert len(parse('cisa',xml))==1
assert parse('cisa',xml)[0][3]=='CVE-2025-1234'
assert stamp('2026-12-21 21:31:42.0').year==2026
with TemporaryDirectory() as folder:
    dest=Path(folder)/'a.json'
    collect(lambda url,n:xml,dest)
    before=dest.read_text()
    collect(lambda url,n:b'<rss/>',dest)
    assert before==dest.read_text()
print('Publisher URL, metadata, deduplication and outage tests passed')
