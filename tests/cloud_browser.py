"""Browser-level cloud round trip with isolated storage and real server."""
from pathlib import Path
from tempfile import TemporaryDirectory
import os, subprocess, time, urllib.request, socket
from playwright.sync_api import sync_playwright, expect
root=Path(__file__).resolve().parents[1]
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0))
    port=sock.getsockname()[1]
origin=f'http://127.0.0.1:{port}'
with TemporaryDirectory() as tmp:
    env={**os.environ,'PORT':str(port),'HOST':'127.0.0.1','PUBLIC_ORIGIN':origin,'ALLOW_REGISTRATION':'true','DB_PATH':str(Path(tmp)/'cloud.sqlite')}
    server=subprocess.Popen(['node','server/index.mjs'],cwd=root,env=env)
    try:
        for attempt in range(50):
            try:
                with urllib.request.urlopen(origin+'/api/status',timeout=1) as response:
                    if response.status==200: break
            except OSError: time.sleep(.2)
        else: raise RuntimeError('Cloud server did not start')
        with sync_playwright() as pw:
            browser=pw.chromium.launch()
            a=browser.new_context(viewport={'width':390,'height':844})
            b=browser.new_context(viewport={'width':390,'height':844})
            pa,pb=a.new_page(),b.new_page()
            password='test-login-password-123'
            key='test-encryption-password-123'
            def open_app(page):
                page.set_default_timeout(15000)
                page.goto(origin)
                expect(page.locator('[data-action=new]')).to_be_visible()
            def create(page,name):
                page.locator('[data-nav=home]').click()
                page.locator('[data-action=new]').click()
                page.locator('#pn').fill(name)
                page.locator('dialog [type=submit]').click()
                expect(page.locator('h1')).to_have_text(name)
            def cloud(page):
                page.locator('[data-nav=settings]').click()
                page.locator('[data-action=cloud]').click()
            def auth(page,register):
                cloud(page)
                page.locator('#cloudUser').fill('browseruser')
                page.locator('#cloudLoginPass').fill(password)
                page.locator('#cloudMode').select_option('register' if register else 'login')
                page.locator('dialog [type=submit]').click()
                expect(page.locator('dialog')).not_to_be_visible()
            def action(page,mode,secret,ok=True):
                page.locator('#cloudAction').select_option(mode)
                page.locator('#cloudKey').fill(secret)
                page.locator('dialog [name=confirm]').check()
                page.locator('dialog [type=submit]').click()
                if ok: expect(page.locator('dialog')).not_to_be_visible()
                else:
                    expect(page.locator('#toast')).to_contain_text('كلمة المرور غير صحيحة')
                    expect(page.locator('dialog')).to_be_visible()
                    page.locator('[data-close]').click()
            def revision(page):
                return page.evaluate("async()=> (await (await fetch('/api/snapshot',{cache:'no-store'})).json()).revision")
            def names(page):
                page.locator('[data-nav=projects]').first.click()
                return page.locator('.project strong').all_text_contents()
            open_app(pa);create(pa,'عملية الجهاز الأول');auth(pa,True)
            cloud(pa);expect(pa.locator('#cloudRevision')).to_have_text('0')
            action(pa,'push',key);assert revision(pa)==1
            raw=pa.evaluate("async()=>await (await fetch('/api/snapshot')).text()")
            assert 'عملية الجهاز الأول' not in raw and key not in raw
            open_app(pb);create(pb,'عملية الجهاز الثاني');auth(pb,False)
            cloud(pb);expect(pb.locator('#cloudRevision')).to_have_text('1')
            action(pb,'push','incorrect-key-123',False);assert revision(pb)==1
            # Device B pushes its own project without losing A's remote-only project.
            cloud(pb);action(pb,'push',key);assert revision(pb)==2
            cloud(pa);action(pa,'merge',key)
            assert set(names(pa))=={'عملية الجهاز الأول','عملية الجهاز الثاني'}
            cloud(pb);action(pb,'merge',key)
            assert set(names(pb))=={'عملية الجهاز الأول','عملية الجهاز الثاني'}
            # Divergent versions of the same project must stop by default.
            cloud(pa);action(pa,'push',key);assert revision(pa)==3
            cloud(pb);action(pb,'merge',key)
            pb.locator('[data-nav=projects]').first.click()
            pb.locator('[data-action=open]').filter(has_text='عملية الجهاز الأول').click()
            pb.locator('[data-action=editProject]').click()
            pb.locator('#pn').fill('عملية معدلة')
            pb.locator('dialog [type=submit]').click()
            expect(pb.locator('h1')).to_have_text('عملية معدلة')
            cloud(pb);pb.locator('#cloudKey').fill(key)
            pb.locator('dialog [name=confirm]').check()
            pb.locator('dialog [type=submit]').click()
            expect(pb.locator('#toast')).to_contain_text('يوجد تعارض')
            assert revision(pb)==3
            pb.locator('#cloudConflict').select_option('local')
            pb.locator('dialog [type=submit]').click()
            expect(pb.locator('dialog')).not_to_be_visible()
            assert revision(pb)==4
            cloud(pa);pa.locator('#cloudAction').select_option('merge')
            pa.locator('#cloudConflict').select_option('remote')
            action(pa,'merge',key)
            assert set(names(pa))=={'عملية معدلة','عملية الجهاز الثاني'}
            # Restore an earlier encrypted snapshot as a new cloud revision.
            cloud(pa);pa.locator('#cloudHistory').click()
            pa.locator('#historyRevision').select_option('3')
            pa.locator('#historyKey').fill('incorrect-key-123')
            pa.locator('#historyConfirm').check()
            pa.locator('dialog [type=submit]').click()
            expect(pa.locator('#toast')).to_contain_text('كلمة المرور غير صحيحة')
            assert revision(pa)==4
            pa.locator('#historyKey').fill(key)
            pa.locator('dialog [type=submit]').click()
            expect(pa.locator('dialog')).not_to_be_visible()
            assert revision(pa)==5
            assert set(names(pa))=={'عملية معدلة','عملية الجهاز الثاني'}
            cloud(pa);pa.locator('#cloudConflict').select_option('remote')
            action(pa,'merge',key)
            assert set(names(pa))=={'عملية الجهاز الأول','عملية الجهاز الثاني'}
            # Team UI uses a separate membership domain.
            pa.locator('[data-nav=settings]').click()
            pa.locator('[data-action=teams]').click()
            pa.locator('#teamCreate').click()
            pa.locator('#teamName').fill('فريق الصيانة')
            pa.locator('dialog [type=submit]').click()
            expect(pa.locator('dialog')).not_to_be_visible()
            pa.locator('[data-action=teams]').click()
            expect(pa.locator('#teamList')).to_contain_text('فريق الصيانة')
            pa.locator('[data-team-op=open]').click()
            expect(pa.locator('#teamMembers')).to_contain_text('browseruser')
            expect(pa.locator('#teamInvite')).to_be_visible()
            pa.locator('[data-close]').click()
            # API must not be cached by the PWA when offline.
            pa.wait_for_function('!!navigator.serviceWorker.controller',timeout=15000)
            a.set_offline(True)
            assert pa.evaluate("async()=>{try{await fetch('/api/status',{cache:'no-store'});return false}catch{return true}}")
            a.set_offline(False)
            cloud(pa);pa.locator('#cloudSessions').click()
            pa.locator('#sessionPassword').fill(password)
            pa.locator('dialog [type=submit]').click()
            expect(pa.locator('dialog')).not_to_be_visible()
            assert pb.evaluate("async()=> (await fetch('/api/snapshot')).status")==401
            assert revision(pa)==5
            assert set(names(pb))=={'عملية معدلة','عملية الجهاز الثاني'}
            auth(pb,False)
            cloud(pb);pb.locator('#cloudLogout').click()
            expect(pb.locator('dialog')).not_to_be_visible()
            assert pb.evaluate("async()=> (await fetch('/api/snapshot')).status")==401
            assert set(names(pb))=={'عملية معدلة','عملية الجهاز الثاني'}
            browser.close()
            print('PASS: registration, login, encryption, wrong-key rejection, remote-only preservation, two-device merge, offline API exclusion, logout and local retention',flush=True)
    finally:
        server.terminate()
        try: server.wait(timeout=5)
        except subprocess.TimeoutExpired: server.kill();server.wait()
