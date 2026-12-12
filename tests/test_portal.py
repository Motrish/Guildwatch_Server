import os, tempfile, time, unittest, re
from pathlib import Path
tmp = tempfile.TemporaryDirectory()
os.environ["GUILDSYNC_DB"] = str(Path(tmp.name)/"test.db")
from app import app, connect
from werkzeug.security import generate_password_hash

class PortalTest(unittest.TestCase):
    def setUp(self):
        app.config.update(TESTING=True,SESSION_COOKIE_SECURE=False,PASSKEY_ORIGIN='https://guildsync.motrish.de',GUILD_STORAGE_LIMIT=16*1024*1024,GUILD_DAILY_UPLOAD_LIMIT=64*1024*1024)
        with connect() as db:
            for table in ("account_calendars","character_claims","claim_requests","armory_attempt","armory_cache","passkey_challenges","passkeys","totp_enrollment","web_sessions","admin_mfa","security_audit","upload_budget","discord_raid_posts","discord_baseline","discord_seen","discord_config","raid_role_visibility","guild_view_data","guild_view_visibility","item_tooltips","item_catalog","ginvite_crafters","recipe_visibility","recipe_catalog","ginvite_rosters","ginvite_visibility","personal_feeds","hidden_events","members","guild_keys","guilds","users","attempts","snapshots"):
                db.execute("DELETE FROM "+table)
            db.execute("INSERT INTO users(id,username,password,admin) VALUES (1,'leader',?,1)",(generate_password_hash("test-password-123"),))
            db.execute("INSERT INTO guilds(id,realm,name,owner,approved,visibility,calendar,names,statuses) VALUES ('g1','Forever','Guild A',1,1,'public',1,1,1)")
            db.execute("INSERT INTO guilds(id,realm,name,owner,approved,visibility,calendar) VALUES ('g2','Forever','Guild B',1,1,'private',1)")
            import hashlib
            for key,kind in (("upload-key","upload"),("read-key","calendar")):
                db.execute("INSERT INTO guild_keys(guild_id,digest,kind,label,created) VALUES ('g1',?,?,?,0)",(hashlib.sha256(key.encode()).hexdigest(),kind,kind))
            db.execute("DELETE FROM portal_config WHERE name LIKE 'mfa_pending:%'")
        self.c=app.test_client()
        self.payload=dict(schemaVersion=1,guild="Guild A",realm="Forever",exportedAt=int(time.time()),events=[dict(id="1",title="Test raid",startTime="2099-12-11T20:00:00",description="Test",participantsComplete=True,participants=[dict(name="Testmage",status=6,level=60,**{"class":"MAGE"})])])
    def upload(self,key="upload-key",payload=None):
        return self.c.post("/api/v1/sync/calendar",json=payload or self.payload,headers={"Authorization":"Bearer "+key})
    def login(self):
        r=self.c.get("/login")
        csrf=re.search(r'name="csrf" value="([^"]+)"',r.get_data(as_text=True)).group(1)
        self.assertEqual(self.c.post("/login",data=dict(csrf=csrf,username="leader",password="test-password-123")).status_code,302)
    def test_scoped_upload_and_public_redaction(self):
        self.assertEqual(self.upload("wrong").status_code,401)
        self.assertEqual(self.upload("read-key").status_code,401)
        self.assertEqual(self.upload(payload=dict(self.payload,guild="Guild B")).status_code,403)
        self.assertEqual(self.upload().status_code,200)
        self.assertFalse(self.upload().json["accepted"])
        self.assertEqual(self.c.get("/api/v1/guilds/g2/events").status_code,404)
        self.assertEqual(self.c.get("/guild/g2/calendar.ics").status_code,404)
        self.assertIn("Testmage",self.c.get("/guild/g1").get_data(as_text=True))
        self.assertIn("Test raid",self.c.get("/guild/g1/calendar.ics").get_data(as_text=True))
        with connect() as db: db.execute("UPDATE guilds SET names=0 WHERE id='g1'")
        self.assertNotIn("Testmage",self.c.get("/api/v1/guilds/g1/events").get_data(as_text=True))
        with connect() as db: db.execute("INSERT INTO hidden_events VALUES ('g1','1')")
        self.assertNotIn("Test raid",self.c.get("/guild/g1/calendar.ics").get_data(as_text=True))
    def test_login_settings_and_csrf(self):
        self.assertEqual(self.c.get("/guild/g1/settings").status_code,404)
        self.login()
        self.assertEqual(self.c.get("/dashboard").status_code,200)
        self.assertEqual(self.c.get("/account").status_code,200)
        self.assertEqual(self.c.get("/guild/g1/settings").status_code,200)
        self.assertEqual(self.c.post("/guild/g1/keys",data={"kind":"upload"}).status_code,400)
    def test_ginvite_scoping_and_visibility(self):
        data=dict(schemaVersion=1,guild="Guild A",realm="Forever",exportedAt=int(time.time()),characters=[dict(name="Example",level=60,role="TH",specialization="Protection",private="must-not-store")])
        def send(key,payload):
            return self.c.post("/api/v1/sync/ginvite",json=payload,headers={"Authorization":"Bearer "+key})
        self.assertEqual(send("read-key",data).status_code,401)
        self.assertEqual(send("upload-key",dict(data,guild="Guild B")).status_code,403)
        self.assertEqual(send("upload-key",dict(data,characters=[dict(name="Bad",level=999)])).status_code,400)
        self.assertTrue(send("upload-key",data).json["accepted"])
        self.assertFalse(send("upload-key",data).json["accepted"])
        self.assertEqual(self.c.get("/guild/g1/roster").status_code,404)
        with connect() as db:
            row=db.execute("SELECT payload FROM ginvite_rosters WHERE guild_id='g1'").fetchone()
            self.assertNotIn("must-not-store",row[0])
            db.execute("INSERT INTO ginvite_visibility VALUES ('g1',1)")
        self.assertIn("Example",self.c.get("/guild/g1/roster").get_data(as_text=True))
        self.assertEqual(self.c.get("/guild/g2/roster").status_code,404)
        with connect() as db: db.execute("UPDATE guild_keys SET revoked=1")
        self.assertEqual(send("upload-key",data).status_code,401)
    def test_recipe_import_search_visibility_and_staleness(self):
        stamp=int(time.time())
        c=dict(name="Crafter",updatedAt=stamp,professions=[dict(professionId=186,name="Mining",skill=300,maxSkill=300,recipes=[dict(spellId=2657,itemId=2840),dict(spellId=2657,itemId=2840)])])
        data=dict(schemaVersion=1,guild="Guild A",realm="Forever",exportedAt=stamp,characters=[dict(name="Crafter",level=60)],crafters=[c])
        def send(payload,key="upload-key"):
            return self.c.post("/api/v1/sync/ginvite",json=payload,headers={"Authorization":"Bearer "+key})
        self.assertEqual(send(data,"read-key").status_code,401)
        self.assertEqual(send(dict(data,guild="Guild B")).status_code,403)
        # Existing old client snapshot with same timestamp must not block recipe import.
        old=dict(data); old.pop("crafters")
        self.assertTrue(send(old).json["accepted"])
        self.assertTrue(send(data).json["accepted"])
        self.assertEqual(send(data).json["updatedCrafters"],0)
        self.assertEqual(send(dict(data,crafters=[dict(c,updatedAt=stamp-1,professions=[])])).json["updatedCrafters"],0)
        self.assertEqual(self.c.get("/guild/g1/recipes").status_code,404)
        with connect() as db:
            db.execute("INSERT INTO recipe_visibility VALUES ('g1',1)")
            db.execute("INSERT INTO recipe_catalog VALUES (2657,2840,'Kupfer verhütten','Smelt Copper','mining')")
        page=self.c.get("/guild/g1/recipes?q=kupfer&profession=186")
        self.assertEqual(page.status_code,200)
        self.assertIn("Kupfer verhütten",page.get_data(as_text=True))
        self.assertIn("Crafter",page.get_data(as_text=True))
        self.assertIn('data-wow-item="2840"',page.get_data(as_text=True))
        self.assertIn('width="28" height="28"',page.get_data(as_text=True))
        self.assertIn('data-wow-character="Crafter"',page.get_data(as_text=True))
        self.assertNotIn("Kupfer verhütten",self.c.get("/guild/g1/recipes?q=unmatched").get_data(as_text=True))
        self.assertIn("Kupfer verhütten",self.c.get("/guild/g1/recipes?q=Smelt").get_data(as_text=True))
        self.assertEqual(self.c.get("/guild/g2/recipes").status_code,404)
        with connect() as db: db.execute("UPDATE guilds SET visibility='private' WHERE id='g1'")
        self.assertEqual(self.c.get("/guild/g1/recipes").status_code,404)
    def test_extended_views_and_assets(self):
        stamp=int(time.time())
        data=dict(schemaVersion=1,guild="Guild A",realm="Forever",exportedAt=stamp,characters=[dict(name="Example",level=60)],guildViews={"wishlist":[dict(title="Wunschitem",character="Example",detail="",timestamp=stamp,itemId=2840,classToken="",value=0,private="discard")]})
        def send(payload,key="upload-key"):
            return self.c.post("/api/v1/sync/ginvite",json=payload,headers={"Authorization":"Bearer "+key})
        self.assertEqual(send(data,"read-key").status_code,401)
        self.assertEqual(send(dict(data,guild="Guild B")).status_code,403)
        self.assertEqual(send(dict(data,guildViews={"private":[]})).status_code,400)
        self.assertTrue(send(data).json["accepted"])
        self.assertEqual(self.c.get("/guild/g1/modules/wishlist").status_code,404)
        with connect() as db:
            db.execute("INSERT INTO guild_view_visibility VALUES ('g1','wishlist',1)")
            db.execute("INSERT INTO item_catalog VALUES (2840,'Kupferbarren','Copper Bar','inv_ingot_02',1)")
            self.assertNotIn("discard",db.execute("SELECT payload FROM guild_view_data").fetchone()[0])
        page=self.c.get("/guild/g1/modules/wishlist?q=kupfer")
        self.assertEqual(page.status_code,200)
        self.assertIn("Kupferbarren",page.get_data(as_text=True))
        self.assertIn("/assets/wow/inv_ingot_02.jpg",page.get_data(as_text=True))
        self.assertEqual(self.c.get("/assets/wow/inv_ingot_02.jpg").status_code,200)
        self.assertEqual(self.c.get("/assets/wow/classicon_mage.jpg").status_code,200)
        self.assertEqual(self.c.get("/assets/wow/arbitrary.jpg").status_code,404)
        self.assertEqual(self.c.get("/guild/g2/modules/wishlist").status_code,404)
        self.assertEqual(self.c.get("/guild/g1/overview").status_code,200)
        self.upload()
        self.assertIn("Test raid",self.c.get("/guild/g1/month?month=2099-12").get_data(as_text=True))
        self.login()
        self.assertEqual(self.c.get("/guild/g1/settings").status_code,200)
        self.assertEqual(self.c.get("/guild/g1/modules/groups").status_code,200)
    def test_retired_views(self):
        import json
        stamp=int(time.time())
        retired=("onboarding","achievements","members")
        entry=dict(title="Legacy",character="Example",detail="",timestamp=stamp,itemId=0,classToken="",value=0)
        data=dict(schemaVersion=1,guild="Guild A",realm="Forever",exportedAt=stamp,characters=[dict(name="Example",level=60)],guildViews={key:[entry] for key in retired+("community",)})
        with connect() as db:
            for key in retired:
                db.execute("INSERT INTO guild_view_visibility VALUES (?,?,1)",("g1",key))
                db.execute("INSERT INTO guild_view_data VALUES (?,?,?,?)",("g1",key,stamp-1,"[]"))
        response=self.c.post("/api/v1/sync/ginvite",json=data,headers={"Authorization":"Bearer upload-key"})
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.json["updatedViews"],1)
        self.login()
        html=self.c.get("/guild/g1/settings").get_data(as_text=True)
        for key in retired:
            self.assertEqual(self.c.get("/guild/g1/modules/"+key).status_code,404)
            self.assertNotIn('name="'+key+'"',html)
            self.assertNotIn('/modules/'+key,html)
        self.assertEqual(self.c.get("/guild/g1/roster").status_code,200)
        with connect() as db:
            for key in retired:
                self.assertEqual(db.execute("SELECT payload FROM guild_view_data WHERE guild_id=? AND module=?",("g1",key)).fetchone()[0],"[]")
    def test_discord_settings_and_main_links(self):
        stamp=int(time.time())
        payload=dict(schemaVersion=1,guild="Guild A",realm="Forever",exportedAt=stamp,characters=[dict(name="Main",level=60,role="T"),dict(name="Twink",role="HD")])
        def send(p):
            return self.c.post("/api/v1/sync/ginvite",json=p,headers={"Authorization":"Bearer upload-key"})
        self.assertTrue(send(payload).json["accepted"])
        payload["characters"][0].update(main="",classToken="WARRIOR")
        payload["characters"][1].update(main="Main",classToken="PRIEST")
        self.assertTrue(send(payload).json["accepted"])
        self.assertFalse(send(payload).json["accepted"])
        self.assertEqual(self.c.get("/guild/g1/roster").status_code,404)
        self.login()
        view=self.c.get("/guild/g1/roster").get_data(as_text=True)
        self.assertIn("twink-row",view)
        self.assertIn("classicon_priest",view)
        self.assertIn("Heiler",view)
        self.assertIn("Tank",view)
        with self.c.session_transaction() as s:csrf=s["csrf"]
        server="123456789012345678"
        channel="223456789012345678"
        self.assertEqual(self.c.post("/guild/g1/discord",data=dict(csrf=csrf,action="bind",server_id=server)).status_code,302)
        self.assertEqual(self.c.post("/guild/g2/discord",data=dict(csrf=csrf,action="bind",server_id=server)).status_code,409)
        self.assertEqual(self.c.post("/guild/g1/discord",data=dict(csrf=csrf,enabled="on",news_channel=channel,raid_channel=channel,recipe_channel=channel,event_news="on",participant_names="on")).status_code,302)
        self.assertEqual(self.c.post("/guild/g1/discord",data=dict(enabled="on")).status_code,400)
        with connect() as db:
            d=db.execute("SELECT server_id,enabled,news_channel FROM discord_config WHERE guild_id='g1'").fetchone()
            self.assertEqual(d,(server,1,channel))
    def test_tooltip_markup_and_native_classes(self):
        stamp=int(time.time())
        data=dict(self.payload,exportedAt=stamp,guildMembers=[dict(name="Example",level=60,classToken="PRIEST",officerNote="must-not-store")])
        self.assertEqual(self.upload(payload=dict(data,guildMembers=[dict(name="Example",level=60,classToken="FAKE")])).status_code,400)
        self.assertEqual(self.upload(payload=data).status_code,200)
        self.assertNotIn("guildMembers",self.c.get("/api/v1/guilds/g1/events").json)
        self.assertEqual(self.c.get("/guild/g1/roster").status_code,404)
        self.login()
        html=self.c.get("/guild/g1/roster").get_data(as_text=True)
        self.assertIn('data-wow-character="Example"',html)
        self.assertIn('data-wow-class-label="Priester"',html)
        self.assertIn('width="20" height="20"',html)
        self.assertIn("wow-tooltips.css?v=",html)
        self.assertIn("wow-tooltips.js?v=",html)
        self.assertNotIn("must-not-store",html)
        with connect() as db:
            self.assertNotIn("must-not-store",db.execute("SELECT payload FROM snapshots WHERE guild='Guild A'").fetchone()[0])
            db.execute("INSERT INTO item_catalog VALUES (2840,'Kupferbarren','Copper Bar','inv_ingot_02',1)")
            db.execute("INSERT INTO item_tooltips VALUES (?,?,?)",(2840,stamp,'{"id":2840,"name":"Kupferbarren","quality":1,"lines":[{"t":"Handwerksmaterial","r":"","c":"","k":""}],"notes":[]}'))
        tip=self.c.get("/assets/wow/item/2840/tooltip")
        self.assertEqual(tip.status_code,200)
        self.assertEqual(tip.json["lines"][0]["t"],"Handwerksmaterial")
        self.assertEqual(self.c.get("/assets/wow/item/999999999/tooltip").status_code,404)
        from wow_assets import clean_tooltip
        value=clean_tooltip(dict(id=2840,name="Example",q=2,lines=[dict(t="<script>test</script>",r="right",c="not-css",k="unknown")]),2840)
        self.assertEqual(value["lines"][0]["c"],"")
        self.assertEqual(value["lines"][0]["k"],"")
    def test_realm_migration_and_scope(self):
        self.assertEqual(self.upload().status_code,200)
        with connect() as db:
            db.execute("INSERT INTO hidden_events VALUES ('g1','1')")
            db.execute("INSERT INTO discord_config(guild_id,server_id) VALUES ('g1','123456789012345678')")
        typed=dict(self.payload,region="EU",ruleset="PvE",faction="Alliance",exportedAt=self.payload["exportedAt"]+1)
        result=self.upload(payload=typed)
        self.assertEqual(result.status_code,200)
        self.assertEqual(result.json["realm"],"Forever:EU:PvE:Alliance")
        status=self.c.get("/api/v1/sync/status",headers={"Authorization":"Bearer upload-key"}).json
        self.assertEqual((status["guildId"],status["region"],status["ruleset"],status["faction"]),("g1","EU","PvE","Alliance"))
        with connect() as db:
            self.assertEqual(db.execute("SELECT realm FROM snapshots WHERE guild='Guild A'").fetchall(),[("Forever:EU:PvE:Alliance",)])
            self.assertEqual(db.execute("SELECT event_id FROM hidden_events WHERE guild_id='g1'").fetchone()[0],"1")
            self.assertEqual(db.execute("SELECT server_id FROM discord_config WHERE guild_id='g1'").fetchone()[0],"123456789012345678")
        self.assertEqual(self.upload(payload=dict(typed,ruleset="PvP")).status_code,403)
        self.assertEqual(self.upload(payload=dict(typed,faction="Horde")).status_code,403)
        self.assertEqual(self.upload(payload=dict(typed,region="US")).status_code,403)
        self.assertEqual(self.upload().status_code,403)
        self.assertEqual(self.upload(payload=dict(typed,ruleset="invented")).status_code,400)
        self.assertIn("EU · PvE · Allianz",self.c.get("/guild/g1/overview").get_data(as_text=True))
        chars=dict(schemaVersion=1,guild="Guild A",realm="Forever:EU:PvE:Alliance",exportedAt=int(time.time()),characters=[dict(name="Example",level=60)])
        send=lambda d:self.c.post("/api/v1/sync/ginvite",json=d,headers={"Authorization":"Bearer upload-key"})
        self.assertEqual(send(chars).status_code,200)
        self.assertEqual(send(dict(chars,realm="Forever")).status_code,403)
    def test_realm_migration_collision(self):
        with connect() as db:
            db.execute("INSERT INTO guilds(id,realm,name,owner,approved) VALUES ('g3','Forever:EU:PvE:Alliance','Guild A',1,1)")
        self.assertEqual(self.upload(payload=dict(self.payload,region="EU",ruleset="PvE",faction="Alliance")).status_code,409)
        with connect() as db:
            self.assertEqual(db.execute("SELECT realm FROM guilds WHERE id='g1'").fetchone()[0],"Forever")
    def test_mobile_markup(self):
        self.upload()
        page=self.c.get("/guild/g1/month?month=2099-12").get_data(as_text=True)
        self.assertIn('class="month-agenda"',page)
        self.assertIn('class="mobile-guild-nav"',page)
        self.assertIn("Test raid",page)
        self.login()
        html=self.c.get("/dashboard").get_data(as_text=True)
        for name in ("region","ruleset","faction"):self.assertIn('name="'+name+'"',html)
    def test_compact_views_and_role_privacy(self):
        import json
        stamp=int(time.time())
        chars=[dict(name="Testmage",level=60,role="D",classToken="MAGE"),dict(name="Tankname",level=60,role="T",classToken="WARRIOR"),dict(name="Healername",level=60,role="H",classToken="PRIEST"),dict(name="Multi",level=60,role="TH"),dict(name="Unknown",level=60,role="")]
        data=dict(self.payload,events=[dict(self.payload["events"][0],participants=[dict(name=p["name"],status=6,level=60) for p in chars])])
        self.assertEqual(self.upload(payload=data).status_code,200)
        with connect() as db:
            db.execute("INSERT INTO ginvite_rosters VALUES (?,?,?)",("g1",stamp,json.dumps(chars)))
            db.execute("INSERT INTO guild_view_visibility VALUES ('g1','community',1)")
            db.execute("INSERT INTO guild_view_data VALUES (?,?,?,?)",("g1","community",stamp,json.dumps([dict(title="news",character="",detail="Testmage hat etwas erreicht. <script>bad</script>",timestamp=stamp,itemId=0,classToken="",value=0)])))
        page=self.c.get("/guild/g1").get_data(as_text=True)
        self.assertNotIn('class="raid-role-grid"',page)
        community=self.c.get("/guild/g1/modules/community").get_data(as_text=True)
        self.assertNotIn('color:#69CCF0">Testmage',community)
        with connect() as db:
            db.execute("INSERT INTO raid_role_visibility VALUES ('g1',1)")
            db.execute("INSERT INTO ginvite_visibility VALUES ('g1',1)")
        page=self.c.get("/guild/g1").get_data(as_text=True)
        for key in ("T","H","D","multi","unknown"):self.assertIn('data-role="'+key+'"',page)
        self.assertEqual(page.count('data-wow-character="Multi"'),1)
        self.assertIn("Angemeldet",page)
        community=self.c.get("/guild/g1/modules/community").get_data(as_text=True)
        self.assertIn('color:#69CCF0">Testmage',community)
        self.assertIn("&lt;script&gt;bad&lt;/script&gt;",community)
        self.assertNotIn("<script>bad</script>",community)
        with connect() as db:db.execute("UPDATE guilds SET statuses=0 WHERE id='g1'")
        self.assertNotIn('class="raid-status',self.c.get("/guild/g1").get_data(as_text=True))
    def test_personal_feed(self):
        self.upload()
        self.login()
        self.c.get("/guild/g1")
        with self.c.session_transaction() as s: csrf=s["csrf"]
        r=self.c.post("/guild/g1/personal-calendar",data={"csrf":csrf,"character":"Testmage"})
        self.assertEqual(r.status_code,200)
        path=re.search(r'(/personal-calendar/gsp_[A-Za-z0-9_-]+\.ics)',r.get_data(as_text=True)).group(1)
        self.assertIn("Test raid",self.c.get(path).get_data(as_text=True))
        with connect() as db: db.execute("UPDATE guilds SET statuses=0 WHERE id='g1'")
        self.assertEqual(self.c.get(path).status_code,404)

if __name__=="__main__": unittest.main()

class SecurityRegressionTests(PortalTest):
    # Reuse the production test fixture; exercise security controls separately.
    def test_logout_revokes_copied_cookie(self):
        self.login()
        self.c.get("/dashboard")
        cookie=self.c.get_cookie("session")
        with self.c.session_transaction() as s:csrf=s["csrf"]
        self.assertEqual(self.c.post("/logout",data={"csrf":csrf}).status_code,302)
        other=app.test_client()
        other.set_cookie("session",cookie.value)
        self.assertEqual(other.get("/dashboard").status_code,403)
    def security_post(self,path,**data):
        with self.c.session_transaction() as s:csrf=s["csrf"]
        return self.c.post(path,data=dict(csrf=csrf,**data))
    def test_optional_totp_enrollment_and_replay(self):
        from security import totp
        self.login()
        self.assertEqual(self.c.get("/dashboard").status_code,200)
        self.c.get("/account")
        self.assertEqual(self.security_post("/account/totp/start",password="test-password-123").status_code,302)
        with connect() as db:secret=db.execute("SELECT secret FROM totp_enrollment WHERE user_id=1").fetchone()[0]
        step=int(time.time())//30
        self.assertEqual(self.security_post("/account/totp/enable",password="test-password-123",code="invalid").status_code,403)
        self.assertEqual(self.security_post("/account/totp/enable",password="test-password-123",code=totp(secret,step-1)).status_code,302)
        self.assertEqual(self.c.get("/dashboard").status_code,403)
        self.login()
        self.assertEqual(self.c.get("/dashboard").status_code,403)
        self.c.get("/mfa")
        code=totp(secret,step)
        self.assertEqual(self.security_post("/mfa",code=code).status_code,302)
        self.assertEqual(self.c.get("/dashboard").status_code,200)
        self.login()
        self.c.get("/mfa")
        self.assertEqual(self.security_post("/mfa",code=code).status_code,403)
    def test_totp_disable_requires_password_and_code(self):
        from security import totp,new_secret
        self.login()
        self.c.get("/account")
        secret=new_secret()
        with connect() as db:db.execute("INSERT INTO admin_mfa(user_id,secret) VALUES (1,?)",(secret,))
        code=totp(secret,int(time.time())//30)
        self.assertEqual(self.security_post("/account/totp/disable",password="wrong",code=code).status_code,403)
        self.assertEqual(self.security_post("/account/totp/disable",password="test-password-123",code="000000bad").status_code,403)
        self.assertEqual(self.security_post("/account/totp/disable",password="test-password-123",code=code).status_code,302)
        self.login()
        self.assertEqual(self.c.get("/dashboard").status_code,200)
    def test_passkey_challenge_is_single_use_and_origin_bound(self):
        path="/login/passkey/start"
        origin="https://guildsync.motrish.de"
        html=self.c.get("/login",base_url="https://wrong.example").get_data(as_text=True)
        csrf=re.search(r'name="csrf" value="([^"]+)"',html).group(1)
        self.assertEqual(self.c.post(path,data={"csrf":csrf},base_url="https://wrong.example").status_code,400)
        client=app.test_client()
        html=client.get("/login",base_url=origin).get_data(as_text=True)
        csrf=re.search(r'name="csrf" value="([^"]+)"',html).group(1)
        res=client.post(path,data={"csrf":csrf},base_url=origin)
        self.assertEqual(res.status_code,200)
        self.assertEqual(res.json["rpId"],"guildsync.motrish.de")
        self.assertEqual(res.json["userVerification"],"required")
        with connect() as db:self.assertEqual(db.execute("SELECT count(*) FROM passkey_challenges").fetchone()[0],1)
        payload={"csrf":csrf,"credential":"{}"}
        finish="/login/passkey/finish"
        self.assertEqual(client.post(finish,data=payload,base_url=origin).status_code,400)
        self.assertEqual(client.post(finish,data=payload,base_url=origin).status_code,403)
        with connect() as db:self.assertEqual(db.execute("SELECT count(*) FROM passkey_challenges").fetchone()[0],0)
    def test_passkey_registration_requires_session_and_password(self):
        origin="https://guildsync.motrish.de"
        html=self.c.get("/login",base_url=origin).get_data(as_text=True)
        csrf=re.search(r'name="csrf" value="([^"]+)"',html).group(1)
        self.assertEqual(self.c.post("/account/passkeys/start",data={"csrf":csrf,"password":"test-password-123"},base_url=origin).status_code,403)
        self.assertEqual(self.c.post("/login",data=dict(csrf=csrf,username="leader",password="test-password-123"),base_url=origin).status_code,302)
        html=self.c.get("/account",base_url=origin).get_data(as_text=True)
        csrf=re.search(r'name="csrf" value="([^"]+)"',html).group(1)
        self.assertEqual(self.c.post("/account/passkeys/start",data={"csrf":csrf,"password":"bad"},base_url=origin).status_code,403)
        self.assertEqual(self.c.post("/account/passkeys/start",data={"csrf":csrf,"password":"test-password-123"},base_url=origin).status_code,200)
    def test_quota_rolls_back(self):
        app.config["GUILD_STORAGE_LIMIT"]=1
        self.assertEqual(self.upload().status_code,413)
        with connect() as db:self.assertEqual(db.execute("SELECT count(*) FROM snapshots").fetchone()[0],0)
    def test_upload_rate_limit(self):
        for _ in range(12):self.assertEqual(self.upload().status_code,200)
        self.assertEqual(self.upload().status_code,429)
    def test_owner_rechecked_inside_write(self):
        from unittest.mock import patch
        import secrets
        with connect() as db:
            db.execute("INSERT INTO users(id,username,password) VALUES (2,'newowner','unused')")
            db.execute("UPDATE users SET admin=0 WHERE id=1")
        self.login()
        self.c.get("/dashboard")
        with self.c.session_transaction() as s:csrf=s["csrf"]
        original=secrets.token_urlsafe
        transferred=False
        def transfer(*args,**kwargs):
            nonlocal transferred
            if not transferred:
                transferred=True
                with connect() as db:db.execute("UPDATE guilds SET owner=2 WHERE id='g1'")
            return original(*args,**kwargs)
        # Reassign between the initial manage() check and the write transaction.
        with patch("portal.secrets.token_urlsafe",side_effect=transfer):
            response=self.c.post("/guild/g1/keys",data=dict(csrf=csrf,kind="upload"))
        self.assertTrue(transferred)
        self.assertEqual(response.status_code,404)
        with connect() as db:self.assertEqual(db.execute("SELECT count(*) FROM guild_keys").fetchone()[0],2)

class CharacterProfileTests(PortalTest):
    def test_profile_claim_and_calendar(self):
        import json,hashlib
        stamp=int(time.time())
        with connect() as db:
            db.execute("INSERT INTO ginvite_visibility VALUES ('g1',1)")
            db.execute("INSERT INTO ginvite_rosters VALUES (?,?,?)",("g1",stamp,json.dumps([dict(name="Testmage",level=60,classToken="MAGE"),dict(name="Twink",level=50,main="Testmage",classToken="PRIEST"),dict(name="Other",level=60)])))
            db.execute("INSERT INTO users(id,username,password) VALUES (2,'member',?)",(generate_password_hash("test-password-123"),))
            db.execute("INSERT INTO users(id,username,password) VALUES (3,'outsider',?)",(generate_password_hash("test-password-123"),))
            kid=db.execute("INSERT INTO guild_keys(guild_id,digest,kind,label,created) VALUES ('g1',?,'viewer','member',0)",(hashlib.sha256(b"member-key").hexdigest(),)).lastrowid
            db.execute("INSERT INTO members VALUES ('g1',2,?)",(kid,))
        self.assertIn("Ausrüstung",self.c.get("/guild/g1/character/Testmage").get_data(as_text=True))
        self.assertEqual(self.c.get("/guild/g2/character/Testmage").status_code,404)
        def login(client,name):
            client.get("/login")
            with client.session_transaction() as s:csrf=s["csrf"]
            self.assertEqual(client.post("/login",data=dict(csrf=csrf,username=name,password="test-password-123")).status_code,302)
        def post(client,path,**data):
            client.get("/my-characters")
            with client.session_transaction() as s:csrf=s["csrf"]
            return client.post(path,data=dict(csrf=csrf,**data))
        member=app.test_client();login(member,"member")
        outsider=app.test_client();login(outsider,"outsider")
        self.assertEqual(post(outsider,"/guild/g1/claim",name="Testmage").status_code,404)
        self.assertEqual(post(member,"/guild/g1/claim",name="Twink").status_code,302)
        with connect() as db:
            rid=db.execute("SELECT id FROM claim_requests").fetchone()[0]
            self.assertEqual(db.execute("SELECT count(*) FROM character_claims").fetchone()[0],0)
        self.assertEqual(post(member,f"/guild/g1/claims/{rid}",action="approve").status_code,404)
        self.login()
        self.assertEqual(post(self.c,f"/guild/g1/claims/{rid}",action="approve").status_code,302)
        self.assertIn("Twink",member.get("/my-characters").get_data(as_text=True))
        events=[dict(self.payload["events"][0],id="accepted",title="Accepted raid"),dict(self.payload["events"][0],id="invited",title="Invited raid",participants=[dict(name="Twink",status=0,level=50)]),dict(self.payload["events"][0],id="foreign",title="Foreign raid",participants=[dict(name="Other",status=6,level=60)]),dict(self.payload["events"][0],id="available",title="Available raid",participants=[dict(name="Twink",status=1,level=50)])]
        self.assertEqual(self.upload(payload=dict(self.payload,events=events)).status_code,200)
        self.assertIn("Available raid",member.get("/my-characters?mode=accepted").get_data(as_text=True))
        self.assertNotIn("Invited raid",member.get("/my-characters?mode=accepted").get_data(as_text=True))
        for mode in ("all","accepted"):
            page=post(member,"/my-characters/calendar",mode=mode).get_data(as_text=True)
            token=re.search(r"/my-calendar/(gwa_[A-Za-z0-9_-]+)\.ics",page).group(1)
            path="/my-calendar/"+token+".ics"
            feed=self.c.get(path).get_data(as_text=True)
            self.assertIn("Accepted raid",feed)
            self.assertIn("Available raid",feed)
            self.assertEqual("Invited raid" in feed,mode=="all")
            self.assertNotIn("Foreign raid",feed)
        with connect() as db:db.execute("INSERT INTO hidden_events VALUES ('g1','accepted')")
        self.assertNotIn("Accepted raid",self.c.get(path).get_data(as_text=True))
        self.assertIn("Available raid",self.c.get(path).get_data(as_text=True))
        with connect() as db:db.execute("UPDATE guild_keys SET revoked=1 WHERE id=?",(kid,))
        self.assertNotIn("Available raid",self.c.get(path).get_data(as_text=True))
    def test_designed_duplicate_username(self):
        self.c.get("/register")
        with self.c.session_transaction() as s:csrf=s["csrf"]
        response=self.c.post("/register",data=dict(csrf=csrf,username="leader",password="test-password-123"))
        self.assertEqual(response.status_code,409)
        self.assertIn("Benutzername bereits vergeben",response.get_data(as_text=True))
        self.assertIn("error-page",response.get_data(as_text=True))
    def test_armory_parser(self):
        from armory import clean_equipment,character_slug
        self.assertEqual(character_slug("Test Mage"),"test-mage")
        self.assertEqual(character_slug("../wrong"),"")
        d=dict(character=dict(name="Test Mage"),equipped_items=[dict(item=dict(id=42),name="Test item",slot=dict(name="Kopf"),quality=dict(type="EPIC"),level=dict(value=60))])
        self.assertEqual(clean_equipment(d,"test-mage")[0]["quality"],4)
        with self.assertRaises(ValueError):clean_equipment(d,"other")
