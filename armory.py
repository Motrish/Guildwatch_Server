"""Optional public Blizzard profile API, fixed endpoints, bounded responses and cache."""
import base64
import json
import os
import re
import threading
import time
from urllib.parse import quote, urlencode
from urllib.request import Request, build_opener, HTTPRedirectHandler

SCHEMA="""CREATE TABLE IF NOT EXISTS armory_cache (
region TEXT NOT NULL, slug TEXT NOT NULL, fetched INTEGER NOT NULL,
payload TEXT NOT NULL, PRIMARY KEY(region,slug));
CREATE TABLE IF NOT EXISTS armory_attempt (region TEXT NOT NULL,slug TEXT NOT NULL,attempted INTEGER NOT NULL,PRIMARY KEY(region,slug));"""
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None
_lock=threading.Lock()
_token=None
_opener=build_opener(NoRedirect())
def read_json(req):
    with _opener.open(req,timeout=4) as response:
        raw=response.read(1024*1024+1)
    if len(raw)>1024*1024:raise ValueError("Armory response too large")
    result=json.loads(raw)
    if not isinstance(result,dict):raise ValueError("Invalid response")
    return result
def character_slug(name):
    if not isinstance(name,str) or not 1<=len(name)<=100:return ""
    slug=re.sub(r"\s+","-",name.strip().lower())
    return slug if slug and all(ch.isalpha() or ch=="-" for ch in slug) else ""
def credentials():
    global _token
    client=os.environ.get("BLIZZARD_CLIENT_ID","")
    secret=os.environ.get("BLIZZARD_CLIENT_SECRET","")
    if not client or not secret:return None
    now=time.monotonic()
    if _token and _token[1]>now:return _token[0]
    basic=base64.b64encode((client+":"+secret).encode()).decode("ascii")
    result=read_json(Request("https://oauth.battle.net/token",data=b"grant_type=client_credentials",headers={"Authorization":"Basic "+basic,"Content-Type":"application/x-www-form-urlencoded","Accept":"application/json"}))
    token=result["access_token"]
    if not isinstance(token,str) or not 1<=len(token)<=8192 or "\n" in token or "\r" in token:raise ValueError("Invalid OAuth token")
    _token=(token,now+max(0,min(int(result.get("expires_in",300)),86400)-60))
    return token
def clean_equipment(data,slug):
    character=data.get("character")
    if not isinstance(character,dict) or character_slug(character.get("name"))!=slug:raise ValueError("Character mismatch")
    values=data.get("equipped_items")
    if not isinstance(values,list) or len(values)>40:raise ValueError("Invalid equipment")
    result=[]
    qualities={"POOR":0,"COMMON":1,"UNCOMMON":2,"RARE":3,"EPIC":4,"LEGENDARY":5,"ARTIFACT":6,"HEIRLOOM":7}
    for v in values:
        if not isinstance(v,dict):continue
        item=v.get("item")
        if not isinstance(item,dict) or type(item.get("id")) is not int or not 0<item["id"]<=2147483647:continue
        name=v.get("name")
        if not isinstance(name,str) or not 0<len(name)<=300:continue
        slot=v.get("slot") if isinstance(v.get("slot"),dict) else {}
        quality=v.get("quality") if isinstance(v.get("quality"),dict) else {}
        level=v.get("level") if isinstance(v.get("level"),dict) else {}
        label=slot.get("name") or slot.get("type") or "–"
        q=quality.get("type")
        n=level.get("value")
        result.append(dict(id=item["id"],name=name,slot=str(label)[:60],quality=qualities.get(q,1) if isinstance(q,str) else 1,level=n if type(n) is int and 0<n<10000 else 0))
    return result
def equipment(connect,realm,name,class_token="",testing=False):
    parts=realm.split(":")
    region=parts[1].lower() if len(parts)==4 and parts[0]=="Forever" else ""
    slug=character_slug(name)
    if region not in ("eu","us") or not slug:return dict(items=[],stamp=0,url="",message="Arsenal nicht verfügbar: Realm-Identität oder Name fehlt.")
    url="https://worldofwarcraft.blizzard.com/de-de/forever/"+region+"/armory/character/"+quote(slug,safe="")
    result=dict(items=[],stamp=0,url=url,message="Blizzard-Arsenal derzeit nicht verfügbar.")
    now=int(time.time())
    def cached():
        with connect() as db:
            row=db.execute("SELECT fetched,payload FROM armory_cache WHERE region=? AND slug=?",(region,slug)).fetchone()
            if not row:return None
            return row[0],json.loads(row[1])
    if not os.environ.get("BLIZZARD_CLIENT_ID") or not os.environ.get("BLIZZARD_CLIENT_SECRET") or testing:
        result["message"]="Blizzard-API noch nicht eingerichtet."
        return result
    old=cached()
    if not old or now-old[0]>21600:
        if _lock.acquire(blocking=False):
            try:
                allowed=False
                # Reserve refresh in shared SQLite before networking, at most 12/minute across workers.
                with connect() as db:
                    db.execute("BEGIN IMMEDIATE")
                    minute=now//60
                    key="armory-budget:"+str(minute)
                    count=db.execute("SELECT value FROM portal_config WHERE name=?",(key,)).fetchone()
                    recent=db.execute("SELECT attempted FROM armory_attempt WHERE region=? AND slug=?",(region,slug)).fetchone()
                    existing=db.execute("SELECT fetched FROM armory_cache WHERE region=? AND slug=?",(region,slug)).fetchone()
                    if (not count or int(count[0])<12) and (not recent or now-recent[0]>=900) and (not existing or now-existing[0]>21600):
                        allowed=True
                        db.execute("DELETE FROM portal_config WHERE name LIKE 'armory-budget:%' AND name<>?",(key,))
                        db.execute("INSERT INTO portal_config VALUES (?, '1') ON CONFLICT(name) DO UPDATE SET value=CAST(value AS INTEGER)+1",(key,))
                        db.execute("INSERT INTO armory_attempt VALUES (?,?,?) ON CONFLICT(region,slug) DO UPDATE SET attempted=excluded.attempted",(region,slug,now))
                        db.execute("DELETE FROM armory_attempt WHERE attempted<?",(now-7*86400,))
                        db.execute("DELETE FROM armory_attempt WHERE rowid IN (SELECT rowid FROM armory_attempt ORDER BY attempted DESC LIMIT -1 OFFSET 10000)")
                if allowed:
                    try:
                        token=credentials()
                        if token:
                            endpoint=f"https://{region}.api.blizzard.com/profile/wow/character/{quote(slug,safe='')}/equipment?"+urlencode({"namespace":"profile-forever-"+region,"locale":"de_DE" if region=="eu" else "en_US"})
                            values=clean_equipment(read_json(Request(endpoint,headers={"Authorization":"Bearer "+token,"Accept":"application/json"})),slug)
                            if values:
                                with connect() as db:
                                    db.execute("INSERT INTO armory_cache VALUES (?,?,?,?) ON CONFLICT(region,slug) DO UPDATE SET fetched=excluded.fetched,payload=excluded.payload",(region,slug,now,json.dumps(values,ensure_ascii=False)))
                                    db.execute("DELETE FROM armory_cache WHERE fetched<?",(now-7*86400,))
                                    db.execute("DELETE FROM armory_cache WHERE rowid IN (SELECT rowid FROM armory_cache ORDER BY fetched DESC LIMIT -1 OFFSET 10000)")
                    except (OSError,ValueError,TypeError,KeyError,OverflowError):pass
            finally:_lock.release()
    old=cached()
    if old and now-old[0]<=7*86400:
        result["stamp"]=old[0]
        with connect() as db:
            for v in old[1]:
                item=db.execute("SELECT icon FROM item_catalog WHERE id=?",(v["id"],)).fetchone()
                v["icon"]=item[0] if item else "inv_misc_questionmark"
        result["items"]=old[1]
    return result
