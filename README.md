# رَجْعَة | RAJAA v3.1
ذاكرة مرئية للعمليات القابلة للعكس. تطبيق عربي محلي، دون حساب أو خادم، مع PWA قابلة للتثبيت بعد استضافة HTTPS.

## الوظائف
- إنشاء عمليات مستقلة وتسجيل خطوات معاكسة وصور قبل/بعد، جرد القطع، إثبات الاستعادة، قوالب، تقارير، بحث.
- ملصق QR محلي لكل خطوة، تنزيل PNG وطباعة، بحث بالمعرف الدقيق، وقراءة QR من صورة في المتصفحات التي تدعم BarcodeDetector. على Safari أو عند عدم توفر الدعم: اقرأ الرمز بكاميرا الجهاز والصقه يدويًا. الرمز لا يحتوي على بيانات العملية ولا يفتح عملية غير مستوردة على الجهاز.
- علامات مرقمة على الصورة الأصلية (30 علامة لكل خطوة)، وتصفيرها عند استبدال الصورة.
- مقارنة بصرية بالسحب وعرض متجاور بين الصورة الأصلية وصورة الإثبات إن وجدت، وإلا صورة ما بعد التغيير. ليست قياسًا آليًا أو مطابقة هندسية.
- فيديو واحد لكل خطوة (MP4/WebM/MOV، بحد 8 MiB؛ تشغيل الترميز يعتمد على المتصفح).
- نسخ احتياطية مشفرة AES-256-GCM بمفتاح مشتق باستخدام PBKDF2-SHA256 و600,000 دورة وملح عشوائي وIV عشوائي. لا توجد استعادة لكلمة المرور. التشفير للملف المصدّر فقط، وليس لمخزن المتصفح. يستخدم Web Crypto ويتطلب سياقًا آمنًا.
- تصدير عملية واحدة ومشاركتها كملف JSON مع إمكانية الاستيراد؛ الملف غير مشفر. الاستيراد المدمج يتجاوز معرفات العمليات الموجودة ولا يزامن تعديلات الأطراف الأخرى.
- النسخ العادية حتى 80 MiB، والنسخ المشفرة حتى 120 MiB من البيانات قبل التشفير. صدّر العمليات منفصلة عند تجاوز حد النسخة العادية. المخزن المحلي يخضع لحصة المتصفح.
- توافق البيانات مع الإصدارات السابقة عبر التحقق وإضافة الحقول الجديدة. لا تنقل البيانات بين عناوين المواقع تلقائيًا؛ صدّر نسخة من الموقع القديم قبل الانتقال.

## تشغيل محلي
`python -m http.server 8000` من مجلد المشروع، ثم افتح http://localhost:8000 في متصفحك. يمكن فتح index.html مباشرة لكن ميزات التخزين وWeb Crypto والتثبيت تعتمد على المتصفح والسياق.

## GitHub Pages
1. المستودع العام: https://github.com/sooma20/rajaa
2. تم تجهيز الملفات على الفرع main. لا ترفع بياناتك الشخصية أو النسخ الاحتياطية.
3. Settings → Pages → Deploy from a branch → main → /(root) → Save. انتظر ظهور رابط الموقع في GitHub؛ لا يعتبر النشر ناجحًا قبل التحقق منه.
4. على iPhone: Safari → مشاركة → إضافة إلى الشاشة الرئيسية.

## الاختبارات
- `node tests/core.cjs` — 12 مجموعة اختبار ناجحة محليًا (بما فيها QR، الترحيل، التشفير ورفض العبث).
- `pip install playwright && python -m playwright install chromium && python tests/browser.py` — اختبار متصفح أساسي وموسع، معدّ لـ GitHub Actions. لم ينجح تشغيله محليًا بسبب ERR_BLOCKED_BY_ADMINISTRATOR؛ ليس نتيجة اختبار ناجحة. لم تختبر كاميرا جهاز فعلي أو iPhone.

## نطاق الإصدار
لا توجد خدمة ذكاء اصطناعي للتعرف على القطع، حسابات، مزامنة سحابية أو تحرير متزامن، ولا واقع معزز. يتطلب ذلك تصميمًا وتنفيذًا واختبارًا منفصلًا وخدمة خارجية. لا يقرر التطبيق أن الجهاز آمن للتشغيل أو أن الاستعادة صحيحة. اتبع تعليمات المصنع. مكتبة QR المضمنة من Kazuhiko Arase، انظر QR-LICENSE.txt.

## V3.1 — إدارة العمليات
- بحث متعدد الكلمات يدعم إزالة التشكيل وتوحيد أشكال الألف، والبحث برمز القطعة والموقع.
- دمج فلتر النوع والحالة، ترتيب حسب التاريخ أو الاسم أو الخطوات المتبقية، وعدّاد النتائج ومسح الفلاتر.
- وصول مباشر للبحث برمز القطعة من الرئيسية، مع تحديث رقم الإصدار ومخزن PWA.
- الأساس V3.0 اجتاز CI رقم 49478309934 بما فيه Chromium والعمل دون اتصال؛ الإصدار V3.1 يحتاج CI جديدًا.

## V4.0 Alpha 1 — optional encrypted cloud vault
The static application still works without an account. On a Node 22.13+ server, accounts can manually upload encrypted snapshots and merge missing projects. The server stores ciphertext, not the separate encryption password; writes use revision checks. Existing local projects are never overwritten by cloud import. This is an alpha, not a production security audit or automatic sync.

Local development: `ALLOW_REGISTRATION=true node server/index.mjs` and open http://localhost:8080 (not 127.0.0.1 unless PUBLIC_ORIGIN is changed). `node --test tests/cloud.test.mjs` tests isolation, sessions, concurrent writes and registration. Set `DB_PATH` to a persistent private volume. For remote deployment, set `PUBLIC_ORIGIN` to the exact HTTPS origin, use a TLS reverse proxy, and enable registration only when onboarding. The process listens on loopback by default; configure HOST explicitly for a container. Do not expose the SQLite file or backups. The static GitHub Pages site has no cloud API. No real cloud deployment, team access, automated sync, or AI is included yet.

## V4.0 Alpha 2 — safe cloud transfers
- Before replacing a cloud snapshot, the browser verifies the existing encryption password. The upload preserves cloud-only projects; local copies explicitly win on shared IDs. This is not automatic conflict resolution and does not support synchronizing edits to existing projects by import.
- The account identity is checked on snapshot reads and writes, and stale revisions remain rejected. Forms block accidental dismissal while submitting.
- `python tests/cloud_browser.py` checks the real server in two isolated browser contexts, including wrong passwords, encrypted storage, merge, offline API exclusion and logout. Alpha 1 passed CI run 49479242987; Alpha 2 requires a new run.

## V4.0 Alpha 3 — conflict policy and account sessions
- Cloud push and import now stop by default when a shared project ID has different content. Explicitly choose local or cloud versions to proceed. Both sides' unique projects are preserved. This is a manual, snapshot-wide policy, not per-field or real-time synchronization; a local deletion does not delete a remote-only project.
- Users can revoke all other sessions of their own account with current-password confirmation; the current session, local files and cloud snapshots are retained. Added API, core and two-context browser regression tests. Alpha 2 passed CI run 49486787928; Alpha 3 requires its own run.

## V4.0 Alpha 4 — encrypted revision history
The server atomically archives the previous ciphertext on each successful revision update, retaining five previous versions per account. Existing installations migrate on startup. History starts at the next successful write. Failed or stale writes do not create history entries. Restore a selected version as a new revision after verifying both encryption envelopes with the same password. Local data is not changed; explicitly merge afterward. Added API and browser tests. Alpha 3 passed run 49487245935; Alpha 4 requires its own run. No production cloud deployment yet.

## V4.1 Alpha 1 — team membership foundation
Teams are separate from personal snapshots. A registered account may create a team (up to 20 owned teams), invite existing accounts by username (up to 50 memberships per team), assign editor/viewer, remove members or cancel invitations. Invited accounts must accept; they can decline or leave. Owner cannot be removed or leave in this alpha. Membership and role changes are enforced server-side. Team operations, shared encryption keys and live collaboration are not implemented yet. Added API tests for authorization, invitation and role transitions and a browser team creation check. V4.0 Alpha 4 passed CI 49499577584; V4.1 needs new CI. GitHub Pages remains static only.
