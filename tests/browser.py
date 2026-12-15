"""Local smoke test: python -m pip install playwright; playwright install chromium."""
from pathlib import Path
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from functools import partial
from threading import Thread
import os, tempfile, json
from playwright.sync_api import sync_playwright, expect
root=Path(__file__).resolve().parents[1]
server=ThreadingHTTPServer(('127.0.0.1',0),partial(SimpleHTTPRequestHandler,directory=str(root)))
Thread(target=server.serve_forever,daemon=True).start()
url=f'http://127.0.0.1:{server.server_port}/'
with sync_playwright() as p:
    args={'args':['--no-sandbox','--disable-dev-shm-usage']}
    if os.environ.get('CHROMIUM_PATH'): args['executable_path']=os.environ['CHROMIUM_PATH']
    browser=p.chromium.launch(**args)
    ctx=browser.new_context(viewport={'width':390,'height':844},is_mobile=True,has_touch=True,accept_downloads=True)
    page=ctx.new_page(); page.set_default_timeout(15000); page.set_default_navigation_timeout(15000); errors=[]; page.on('pageerror',lambda e:errors.append(str(e)))
    page.goto(url); expect(page.locator('[data-action=new]')).to_be_visible()
    print('Checking creation and inventory',flush=True)
    # Create project and two steps, one requiring proof.
    page.locator('[data-action=new]').click(); page.locator('#pn').fill('اختبار جهاز'); page.locator('dialog [type=submit]').click()
    expect(page.locator('h1')).to_have_text('اختبار جهاز')
    for action,undo,qty,proof in [('أ','استعادة أ',2,False),('ب','استعادة ب',3,True)]:
        page.locator('[data-action=add]').click(); page.locator('#sa').fill(action); page.locator('#su').fill(undo); page.locator('#sl').fill('A'); page.locator('#part').fill('برغي'); page.locator('#quantity').fill(str(qty));
        if proof: page.locator('[name=verify]').check()
        page.locator('dialog [type=submit]').click(); expect(page.locator('dialog')).not_to_be_visible()
    expect(page.locator('.inventory-row')).to_contain_text('0 / 5')
    print('Checking QR, markers and comparison',flush=True)
    # V3: label generation, photo pin, and comparison slider.
    page.locator('[data-action=editStep]').first.click()
    page.locator('#before').set_input_files(str(root/'icon-192.png')); page.locator('#after').set_input_files(str(root/'icon-512.png'))
    page.locator('dialog [type=submit]').click(); expect(page.locator('dialog')).not_to_be_visible()
    page.locator('[data-action=label]').first.click(); expect(page.locator('#qrCanvas')).to_be_visible()
    assert page.locator('#qrCanvas').evaluate('(c)=>c.width>0 && c.width===c.height')
    page.locator('[data-close]').click()
    page.locator('[data-action=pins]').first.click(); page.locator('#pinName').fill('موصل A'); page.locator('#pinStage img').click(); expect(page.locator('.pin-dot')).to_have_count(1)
    page.locator('#pinSave').click(); expect(page.locator('dialog')).not_to_be_visible()
    page.locator('[data-action=compare]').first.click(); page.locator('#compareRange').fill('75'); assert '25%' in page.locator('#compareOverlay').evaluate('(x)=>x.style.clipPath'); page.locator('[data-close]').click()
    print('Checking persistence and reverse sequence',flush=True)
    # Check persistence and strict reverse order.
    page.reload(); page.locator('[data-nav=projects]').first.click(); page.locator('[data-action=open]').first.click(); expect(page.locator('.inventory-row')).to_contain_text('0 / 5')
    page.locator('[data-action=start]').click(); page.locator('dialog [type=submit]').click(); expect(page.locator('.current h2')).to_have_text('استعادة ب'); expect(page.locator('[data-action=check]')).to_be_disabled()
    page.locator('[data-action=proof]').click(); page.locator('#evidence').set_input_files(str(root/'icon-192.png')); page.locator('dialog [type=submit]').click(); expect(page.locator('[data-action=check]')).to_be_enabled(); page.locator('[data-action=check]').click(); expect(page.locator('.current h2')).to_have_text('استعادة أ'); expect(page.locator('.inventory-row')).to_contain_text('3 / 5')
    page.locator('[data-action=check]').click(); expect(page.locator('.inventory-row')).to_contain_text('5 / 5'); expect(page.locator('.completed')).to_have_count(2)
    page.locator('[data-action=uncheck]').click(); expect(page.locator('.current h2')).to_have_text('استعادة أ'); expect(page.locator('.inventory-row')).to_contain_text('3 / 5')
    page.locator('[data-action=report]').click(); assert 'استعادة ب' in page.locator('#reportText').input_value(); page.locator('[data-close]').click()
    page.locator('[data-action=duplicate]').click(); expect(page.locator('h1')).to_contain_text('نسخة'); expect(page.locator('.inventory-row')).to_contain_text('0 / 5')
    print('Checking backup export and merge',flush=True)
    # Export and merge backup: existing IDs should not duplicate.
    page.locator('[data-nav=settings]').click();
    with page.expect_download() as d: page.locator('[data-action=export]').click()
    with tempfile.TemporaryDirectory() as t:
        f=Path(t)/'backup.json'; d.value.save_as(f); raw=json.loads(f.read_text()); assert len(raw['projects'])==2
        page.locator('[data-action=import]').click(); page.locator('#backup').set_input_files(str(f)); page.locator('[name=agree]').check(); page.locator('dialog [type=submit]').click(); expect(page.locator('[data-action=open]')).to_have_count(2)
    print('Checking V3.1 combined filters, sorting and search',flush=True)
    page.locator('[data-nav=projects]').first.click()
    page.locator('#search').fill('اختبار برغي')
    expect(page.locator('[data-action=open]')).to_have_count(2)
    page.locator('#search').fill('غير موجود')
    expect(page.locator('[data-action=open]')).to_have_count(0)
    page.locator('[data-action=clearFilters]').click()
    expect(page.locator('[data-action=open]')).to_have_count(2)
    page.locator('[data-action=filter][data-filter=done]').click()
    expect(page.locator('[data-action=open]')).to_have_count(0)
    page.locator('[data-action=clearFilters]').click()
    page.locator('#sortMode').select_option('oldest')
    expect(page.locator('[data-action=open]').first).not_to_contain_text('نسخة')
    page.locator('#sortMode').select_option('newest')
    expect(page.locator('[data-action=open]').first).to_contain_text('نسخة')
    page.locator('[data-nav=home]').click()
    expect(page.locator('[data-action=lookup]')).to_be_visible()
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), 'horizontal overflow'
    # PWA offline reload after worker activation.
    print('Checking service worker registration and offline reload',flush=True)
    page.wait_for_function("!!navigator.serviceWorker.controller && navigator.serviceWorker.controller.state === 'activated'",timeout=15000)
    assert page.evaluate("navigator.serviceWorker.controller.scriptURL.endsWith('/sw.js')")
    ctx.set_offline(True); page.reload(timeout=15000); expect(page.locator('[data-action=new]')).to_be_visible(); assert not errors, errors
    print('PASS: create, inventory, persistence, reverse order, proof gate, completion, undo, report, duplication, export/import merge, mobile width, offline reload')
    browser.close()
server.shutdown()
