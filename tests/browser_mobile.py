"""Run separately with Playwright/Chromium installed; no external data or live service."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import json,threading,time
from playwright.sync_api import sync_playwright
from werkzeug.serving import make_server
from test_portal import PortalTest,app,connect

fixture=PortalTest()
fixture.setUp()
stamp=int(time.time())
assert fixture.upload(payload=dict(fixture.payload,region="EU",ruleset="PvE",faction="Alliance")).status_code==200
with connect() as db:
    db.execute("INSERT INTO ginvite_visibility VALUES ('g1',1)")
    db.execute("INSERT INTO recipe_visibility VALUES ('g1',1)")
    db.execute("INSERT INTO raid_role_visibility VALUES ('g1',1)")
    for module in ("loot","community","groups"):
        db.execute("INSERT INTO guild_view_visibility VALUES (?,?,1)",("g1",module))
        entry=dict(title="Eintrag",character="VeryLongMainCharacterName Example",detail="VeryLongMainCharacterName Example hat etwas erreicht.",timestamp=stamp,itemId=2840 if module=="loot" else 0,classToken="PALADIN",value=1)
        db.execute("INSERT INTO guild_view_data VALUES (?,?,?,?)",("g1",module,stamp,json.dumps([entry])))
    db.execute("INSERT INTO guild_view_visibility VALUES ('g1','wishlist',1)")
    db.execute("INSERT INTO ginvite_rosters VALUES (?,?,?)",("g1",stamp,json.dumps([dict(name="VeryLongMainCharacterName Example",level=60,role="TH",specialization="Protection / Holy",classToken="PALADIN"),dict(name="VeryLongTwinkCharacterName Example",main="VeryLongMainCharacterName Example",level=42,role="D",classToken="MAGE")])))
    db.execute("INSERT INTO ginvite_crafters VALUES (?,?,?,?)",("g1","crafter",stamp,json.dumps(dict(name="VeryLongMainCharacterName Example",updatedAt=stamp,professions=[dict(professionId=186,name="Mining",skill=300,maxSkill=300,recipes=[dict(spellId=2657,itemId=2840)])]))))
    db.execute("INSERT INTO recipe_catalog VALUES (2657,2840,'Kupfer verhütten','Smelt Copper','mining')")
    db.execute("INSERT INTO item_catalog VALUES (2840,'Kupferbarren','Copper Bar','inv_ingot_02',1)")
    db.execute("INSERT INTO item_tooltips VALUES (?,?,?)",(2840,stamp,json.dumps(dict(id=2840,name="Kupferbarren",quality=1,lines=[dict(t="Handwerksmaterial",r="",c="",k="")],notes=[]))))
server=make_server("127.0.0.1",0,app,threaded=True)
thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
base=f"http://127.0.0.1:{server.server_port}"
try:
    with sync_playwright() as p:
        browser=p.chromium.launch(headless=True)
        for width in (320,390,768,1280):
            mobile=width<=700
            context=browser.new_context(viewport={"width":width,"height":850},device_scale_factor=1,is_mobile=mobile,has_touch=mobile)
            page=context.new_page()
            def visit(path):
                response=page.goto(base+path)
                assert response and response.ok,(width,path,response.status if response else None)
                page.wait_for_load_state("networkidle")
                dimensions=page.evaluate("({w:document.documentElement.clientWidth,s:document.documentElement.scrollWidth})")
                assert dimensions["s"]<=dimensions["w"]+1,(width,path,dimensions)
            for path in ("/","/guild/g1/overview","/guild/g1","/guild/g1/roster","/guild/g1/recipes","/guild/g1/month?month=2099-12","/guild/g1/modules/wishlist"):
                visit(path)
            visit("/guild/g1/month?month=2099-12")
            assert page.locator(".month-agenda").is_visible()==mobile
            assert page.locator(".calendar-scroll").is_visible()!=mobile
            if mobile:
                page.locator(".mobile-guild-nav summary").click()
                assert page.locator(".mobile-guild-nav nav").is_visible()
            visit("/guild/g1/character/VeryLongMainCharacterName%20Example")
            assert page.get_by_role("heading",name="Ausrüstung").is_visible()
            visit("/guild/g1/roster")
            twink=page.locator(".twink-row")
            assert not twink.is_visible()
            page.locator("[data-twink-toggle]").click()
            assert twink.is_visible()
            page.locator("[data-collapse-all]").click()
            assert not twink.is_visible()
            page.locator('[data-member-filter="name"]').fill("LongTwink")
            assert twink.is_visible()
            assert page.locator(".main-row.member-context").is_visible()
            assert page.locator("[data-member-count]").inner_text()=="1 / 2 Charaktere"
            page.locator('[data-member-filter="class"]').select_option("PRIEST")
            assert page.locator("[data-member-empty]").is_visible()
            page.locator("[data-member-reset]").click()
            assert not twink.is_visible()
            for module in ("loot","community","groups"):
                visit("/guild/g1/modules/"+module)
            visit("/guild/g1/modules/loot")
            columns=page.locator(".loot-columns").evaluate("(e)=>getComputedStyle(e).gridTemplateColumns.split(' ').length")
            assert columns==(1 if mobile else 2),(width,columns)
            visit("/guild/g1/recipes")
            recipe=page.locator(".craft-ref").first
            if mobile:
                recipe.tap()
                page.locator(".wow-tooltip.touch-open").wait_for(state="visible")
                page.locator(".wow-tooltip").get_by_text("Handwerksmaterial").wait_for()
                page.locator(".wow-tooltip-close").tap()
                assert not page.locator(".wow-tooltip").is_visible()
                page.locator(".craft-chevron").first.tap()
                assert page.locator(".craft-detail").first.is_visible()
            else:
                recipe.hover()
                page.locator(".wow-tooltip").get_by_text("Handwerksmaterial").wait_for()
            visit("/login")
            page.locator('input[name="username"]').fill("leader")
            page.locator('input[name="password"]').fill("test-password-123")
            page.locator('form.stack button').click()
            page.wait_for_url("**/dashboard")
            visit("/dashboard")
            visit("/guild/g1/settings")
            visit("/guild/g1/claims")
            visit("/my-characters")
            context.close()
        # A real WebAuthn ceremony using Chromium's virtual CTAP2 authenticator.
        origin=f"http://localhost:{server.server_port}"
        app.config["PASSKEY_ORIGIN"]=origin
        context=browser.new_context()
        page=context.new_page()
        cdp=context.new_cdp_session(page)
        cdp.send("WebAuthn.enable")
        auth=cdp.send("WebAuthn.addVirtualAuthenticator",{"options":{"protocol":"ctap2","transport":"internal","hasResidentKey":True,"hasUserVerification":True,"isUserVerified":True,"automaticPresenceSimulation":True}})["authenticatorId"]
        page.goto(origin+"/login")
        page.locator('input[name="username"]').fill("leader")
        page.locator('input[name="password"]').fill("test-password-123")
        page.locator('form.stack button').click()
        page.wait_for_url("**/dashboard")
        page.goto(origin+"/account")
        form=page.locator("[data-passkey-register]")
        form.locator('input[name="label"]').fill("Test authenticator")
        form.locator('input[name="password"]').fill("test-password-123")
        with page.expect_navigation():form.get_by_role("button",name="Passkey erstellen").click()
        assert page.get_by_text("Test authenticator · localhost").is_visible()
        assert len(cdp.send("WebAuthn.getCredentials",{"authenticatorId":auth})["credentials"])==1
        with page.expect_navigation():page.locator(".desktop-nav").get_by_role("button",name="Abmelden").click()
        page.goto(origin+"/login")
        with page.expect_navigation():page.locator("[data-passkey-login]").click()
        assert page.url.endswith("/dashboard")
        page.goto(origin+"/account")
        assert page.get_by_text("Test authenticator · localhost").is_visible()
        cdp.send("WebAuthn.removeVirtualAuthenticator",{"authenticatorId":auth})
        context.close()
        browser.close()
finally:
    server.shutdown();thread.join(timeout=5)
print("Responsive Chromium smoke tests passed.")
