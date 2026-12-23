"""Incremental public CVE and headline embeddings. No visitor inputs."""
import hashlib, html, json, os, re, sqlite3, time, sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import requests, numpy as np
from xml.etree import ElementTree
from functools import lru_cache
BASE='https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/'
MODEL='https://huggingface.co/cisco-ai/SecureBERT2.0-biencoder/resolve/b42d43ac3167e9e4d6ec6afb4f27cba791a2f6a0/'
def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def get(url,limit=50000000):
    with requests.get(url,timeout=(6,25),stream=True) as r:
        r.raise_for_status()
        data=bytearray()
        for block in r.iter_content(65536):
            data.extend(block)
            if len(data)>limit: raise ValueError('size')
        return bytes(data)

@lru_cache
def encoder():
    import torch
    from transformers import AutoTokenizer, AutoModel
    path=Path(os.getenv('MODEL_DIR','cache/model'))
    path.mkdir(exist_ok=True,parents=True)
    for f in 'config.json tokenizer.json special_tokens_map.json tokenizer_config.json model.safetensors'.split():
        if not (path/f).exists():
            (path/f).write_bytes(get(MODEL+f,800000000))
    if hashlib.sha256((path/'model.safetensors').read_bytes()).hexdigest()!='ab97ffc3039e63cde330b9e83b6c359fbbd4cb3eb59c05d804ca29000486ef9e':
        raise ValueError('Unexpected model')
    torch.set_num_threads(2)
    tok=AutoTokenizer.from_pretrained(path,local_files_only=True)
    model=AutoModel.from_pretrained(path,local_files_only=True,use_safetensors=True,attn_implementation='eager').eval()
    @torch.inference_mode()
    def embed(texts):
        inp=tok(texts,return_tensors='pt',padding=True,truncation=True,max_length=96)
        mask=inp.attention_mask.unsqueeze(-1)
        x=(model(**inp).last_hidden_state*mask).sum(1)
        return torch.nn.functional.normalize(x,dim=1).numpy().astype('<f2')
    return embed

def clean(s):
    return ' '.join(html.unescape(re.sub('<[^>]*>','',s)).split())[:350]
def headlines(feed):
    try:
        raw=get(feed[2],5000000)
        if b'<!ENTITY' in raw.upper(): raise ValueError()
        root=ElementTree.fromstring(raw)
        return [clean(x.text) for tag in ('item','entry') for x in root.findall('.//{*}'+tag+'/{*}title') if x.text]
    except Exception:
        print('Feed unavailable',feed[0])
        return []
def parse(doc):
    if doc['cveMetadata']['state']=='REJECTED': return ''
    cna=doc['containers']['cna']
    description=next((x['value'] for x in cna.get('descriptions',[]) if x.get('lang','').startswith('en')), '')
    a=(cna.get('affected') or [{}])[0]
    return ' '.join(str(x) for x in [a.get('vendor',''),a.get('product',''),cna.get('title',''),description]).strip()[:1500]
def record(key):
    _,year,num=key.split('-')
    try:
        doc=json.loads(get(f'{BASE}{year}/{int(num)//1000}xxx/{key}.json',4000000))
        if doc['cveMetadata']['cveId']==key: return parse(doc)
    except Exception: pass
    return None

def open_index(folder):
    folder.mkdir(exist_ok=True,parents=True)
    db=sqlite3.connect(folder/'vectors.sqlite')
    db.executescript("""
    CREATE TABLE IF NOT EXISTS records(id TEXT PRIMARY KEY, revision TEXT, hash TEXT, vector BLOB, seen INTEGER);
    CREATE TABLE IF NOT EXISTS queue(id TEXT PRIMARY KEY, revision TEXT, priority INTEGER);
    """)
    return db

def enqueue(db,batches):
    for b in batches:
        for kind in ('new','updated'):
            for x in b.get(kind,[]):
                key=x['cveId']
                if not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,12}',key): continue
                rev=x.get('dateUpdated') or b['fetchTime']
                db.execute("""INSERT INTO queue SELECT ?,?,? WHERE NOT EXISTS
                (SELECT 1 FROM records WHERE id=? AND revision>=?)
                ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,priority=max(priority,excluded.priority)
                WHERE excluded.revision>queue.revision""",(key,rev,2 if kind=='new' else 1,key,rev))
    db.commit()

def update(db,items):
    now=int(time.time())
    missing=[]
    for key,rev,text in items:
        if text is None: continue
        old=db.execute('SELECT hash FROM records WHERE id=?',(key,)).fetchone()
        if old and old[0]==digest(text):
            db.execute('UPDATE records SET seen=?,revision=? WHERE id=?',(now,rev,key))
        elif text:
            missing.append((key,rev,text))
            continue
        else:
            db.execute('INSERT OR REPLACE INTO records VALUES(?,?,?,NULL,?)',(key,rev,digest(text),now))
        db.execute('DELETE FROM queue WHERE id=?',(key,))
    for i in range(0,len(missing),16):
        batch=missing[i:i+16]
        vectors=encoder()([x[2] for x in batch])
        if not np.isfinite(vectors).all():raise ValueError('Invalid embeddings')
        for (key,rev,text),vec in zip(batch,vectors):
            db.execute('INSERT OR REPLACE INTO records VALUES(?,?,?,?,?)',(key,rev,digest(text),vec.tobytes(),now))
            db.execute('DELETE FROM queue WHERE id=?',(key,))
        db.commit()
    db.commit()
    return len(missing)

def news_update(db,seed,public=()):
    titles={clean(x[1]) for x in seed['stories'] if x[3]>1000*(time.time()-90*86400)}
    titles.update(public)
    with ThreadPoolExecutor(4) as pool:
        for group in pool.map(headlines,seed['feeds']):titles.update(group)
    db.execute("DELETE FROM records WHERE id LIKE 'n%' AND seen<?",(time.time()-90*86400,))
    return update(db,[('n'+digest(s)[:24],'',s) for s in sorted(titles)[:5000] if s])

def poll(db,limit):
    latest=json.loads(get(BASE+'delta.json'))
    try: batches=json.loads(get(BASE+'deltaLog.json',120000000))
    except Exception:
        print('::warning::Change history unavailable')
        batches=[]
    enqueue(db,[latest]+batches)
    jobs=db.execute('SELECT id,revision FROM queue ORDER BY revision DESC,priority DESC LIMIT ?',(limit,)).fetchall()
    with ThreadPoolExecutor(4) as pool:
        for i in range(0,len(jobs),32):
            batch=jobs[i:i+32]
            texts=pool.map(record,[x[0] for x in batch])
            print('Embedded',update(db,[(k,r,t) for (k,r),t in zip(batch,texts)]),flush=True)

def neighbors(db,news,changed=None):
    from itertools import islice
    rows=db.execute('SELECT id, vector FROM records WHERE vector IS NOT NULL AND (id LIKE "n%")=? ORDER BY id',(int(news),))
    size=db.execute('SELECT count(*) FROM records WHERE vector IS NOT NULL AND (id LIKE "n%")=?',(int(news),)).fetchone()[0]
    keys=[]
    matrix=np.empty((size,768),np.float32)
    for i,(k,v) in enumerate(rows):
        keys.append(k)
        matrix[i]=np.frombuffer(v,'<f2')
    selected=iter(i for i,k in enumerate(keys) if changed is None or k in changed)
    while batch:=list(islice(selected,24)):
        scores=matrix[batch]@matrix.T
        for i,row in zip(batch,scores):
            row[i]=-2
            best=np.argpartition(-row,min(6,size-1))[:6]
            yield keys[i], [[keys[j],round(min(1.,float(row[j])),3)] for j in sorted(best,key=lambda j:-row[j]) if row[j]>=(.72 if news else .65)]

def write(path,data):
    blob=json.dumps(data,separators=(',',':'),sort_keys=True).encode()
    if not path.exists() or path.read_bytes()!=blob:
        tmp=path.with_suffix('.tmp')
        tmp.write_bytes(blob)
        tmp.replace(path)

def export(db,out):
    out.mkdir(parents=True,exist_ok=True)
    previous=out/'state.json'
    old=json.loads(previous.read_text()) if previous.exists() else {}
    state=dict(db.execute("SELECT id,substr(hash,1,24) FROM records WHERE vector IS NOT NULL AND id LIKE 'CVE-%'"))
    changed={k for k in state if state[k]!=old.get(k)}
    deleted=old.keys()-state.keys()
    invalid=changed|deleted
    # Refresh older candidates in rotation as new records arrive.
    if state:
        buckets=sorted({(k[4:8],k[-1]) for k in state})
        slot=buckets[int(time.time()//900)%len(buckets)]
        changed.update(k for k in state if (k[4:8],k[-1])==slot and int(digest(k)[:4],16)%8==int(time.time()//900)//len(buckets)%8)
    if changed or deleted:
        shards={}
        for path in out.glob('cve-????-?.json'):
            for key,links in json.loads(path.read_text()).items():
                if key not in state: continue
                if any(x[0] in invalid for x in links):changed.add(key)
                shards.setdefault(key.split('-')[1]+'-'+key[-1],{})[key]=links
        for key,links in neighbors(db,False,changed):
            shards.setdefault(key.split('-')[1]+'-'+key[-1],{})[key]=links
        for year in {k.split('-')[1]+'-'+k[-1] for k in set(old)|set(state)}:
            write(out/f'cve-{year}.json',shards.get(year,{}))
        write(previous,state)
    news=dict(neighbors(db,True))
    write(out/'news.json',news)
    print('Indexed',len(state),'CVEs and',len(news),'headlines. Queued',db.execute('SELECT count(*) FROM queue').fetchone()[0])


def bulk():
    import zipfile, shutil
    path=Path('cache/full.zip')
    if not path.exists():
        release=json.loads(get('https://api.github.com/repos/CVEProject/cvelistV5/releases/latest'))
        url=next(x['browser_download_url'] for x in release['assets'] if '_all_CVEs_at_midnight.zip' in x['name'])
        if not url.startswith('https://github.com/CVEProject/cvelistV5/releases/download/'):raise ValueError()
        with requests.get(url,timeout=(10,120),stream=True) as r, path.with_suffix('.part').open('wb') as f:
            r.raise_for_status()
            for b in r.iter_content(1024*1024):
                f.write(b)
                if f.tell()>2500000000:raise ValueError()
        path.with_suffix('.part').replace(path)
    archive=zipfile.ZipFile(path)
    if len(archive.filelist)<10:
        name=next(n for n in archive.namelist() if n.endswith('.zip'))
        if archive.getinfo(name).file_size>3000000000:raise ValueError()
        with archive.open(name) as source, open('cache/inner.zip','wb') as target:
            shutil.copyfileobj(source,target)
        archive.close()
        archive=zipfile.ZipFile('cache/inner.zip')
    return archive

def backfill(db,limit):
    with bulk() as archive:
        files={Path(n).stem:n for n in archive.namelist() if re.search(r'/CVE-[0-9]{4}-[0-9]{4,12}\.json$',n)}
        if len(files)<100000:raise ValueError('Incomplete bulk release')
        known={x[0] for x in db.execute("SELECT id FROM records WHERE id LIKE 'CVE-%'")}
        todo=sorted(files.keys()-known,reverse=True)
        print('Archive records remaining including rejected IDs',len(todo))
        batch=[]
        for k in todo[:limit]:
            try:
                if archive.getinfo(files[k]).file_size>8000000:continue
                doc=json.loads(archive.read(files[k]))
                if doc['cveMetadata']['cveId']!=k:continue
                batch.append((k,doc['cveMetadata'].get('dateUpdated') or '',parse(doc)))
            except (KeyError,ValueError,TypeError): print('Skipped',k)
        update(db,batch)

import base64
def restore(db):
    for file in Path('vectors').glob('*.jsonl'):
        with file.open() as handle:
            for line in handle:
                key,rev,h,v,s=json.loads(line)
                blob=None
                if v:
                    x=np.frombuffer(base64.b64decode(v),np.int8).astype('f')
                    blob=(x/np.linalg.norm(x)).astype('<f2').tobytes()
                db.execute('INSERT OR REPLACE INTO records VALUES(?,?,?,?,?)',(key,rev,h,blob,s))
    db.commit()

def persist(db):
    folder=Path('vectors')
    folder.mkdir(exist_ok=True)
    files={}
    for key,rev,h,v,s in db.execute('SELECT * FROM records ORDER BY id'):
        bucket='news' if key.startswith('n') else key.split('-')[1]+'-'+key[-1]
        if v:
            x=np.frombuffer(v,'<f2').astype('f')
            v=base64.b64encode(np.rint(x*(127/np.max(np.abs(x)))).astype('b')).decode()
        files.setdefault(bucket,[]).append(json.dumps([key,rev,h,v,s//86400*86400 if bucket=='news' else 0],separators=(',',':'))+'\n')
    for name,lines in files.items():
        (folder/(name+'.jsonl')).write_text(''.join(lines))

if __name__=='__main__':
    db=open_index(Path('cache'))
    restore(db)
    from feeds import collect
    titles=collect(get,Path('index/publishers.json'))
    try: seed=json.loads(get('https://cyberpulse-intel.pages.dev/news.json',8000000))
    except requests.RequestException:
        print('::warning::News catalog unavailable')
        seed={'feeds':[],'stories':[]}
    news_update(db,seed,titles)
    try: poll(db,int(os.getenv('BATCH_SIZE','128')))
    except requests.RequestException: print('::warning::Recent CVEs unavailable')
    try: backfill(db,int(os.getenv('BACKFILL','1024')))
    except Exception as exc: print('::warning::Bulk import unavailable',type(exc).__name__)
    if not db.execute("SELECT count(*) FROM records WHERE id LIKE 'CVE-%'").fetchone()[0]:
        raise RuntimeError('No CVEs loaded')
    persist(db)
    export(db,Path('index'))
