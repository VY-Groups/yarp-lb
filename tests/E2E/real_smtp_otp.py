#!/usr/bin/env python3
"""Real SMTP STARTTLS + authenticated delivery + live GatewayCore OTP login.

Runs only in disposable GitHub CI against a temporary in-process local SMTP
relay with a self-generated CA. Does NOT access Zoho or user mail credentials.
"""
from __future__ import annotations
from contextlib import contextmanager
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
import asyncio
import email
import json
import os
import re
import smtplib
import ssl
import secrets
import subprocess
import tempfile
import time
from aiosmtpd.controller import Controller
from aiosmtpd.smtp import AuthResult, LoginPassword
from real_control_center import Client, check, gateway, openssl_state, port

MAIL_USER="smtp-fixture@example.invalid"
MAIL_PASSWORD="CI-ONLY-test-app-password-not-real"
ADMIN_PASSWORD="Temporary-Admin-Test-Pass-2219!"

class Mailbox:
    def __init__(self):
        self.messages=[]
        self.auth_calls=0
    def authenticate(self,server,session,envelope,mechanism,auth_data):
        # aiosmtpd exposes AUTH after STARTTLS only; never permit plaintext AUTH.
        if not isinstance(auth_data,LoginPassword):
            return AuthResult(success=False)
        self.auth_calls+=1
        ok=(auth_data.login==MAIL_USER.encode() and
            auth_data.password==MAIL_PASSWORD.encode() and
            bool(getattr(session,"ssl",False)))
        return AuthResult(success=ok)
    async def handle_DATA(self,server,session,envelope):
        if not bool(getattr(session,"ssl",False)):
            return "530 Must issue STARTTLS first"
        self.messages.append(email.message_from_bytes(envelope.content))
        return "250 Accepted in disposable CI mailbox"

@contextmanager
def local_smtp(root:Path,port_number:int):
    certdir=root/"smtp-keys"
    certdir.mkdir(mode=0o700)
    ca=certdir/"ca.pem"
    cakey=certdir/"ca.key"
    key=certdir/"server.key"
    csr=certdir/"server.csr"
    leaf=certdir/"server.pem"
    ext=certdir/"server.ext"
    class CRLResponder(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path!="/ca.crl":
                self.send_error(404)
                return
            payload=(certdir/"ca.crl").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type","application/pkix-crl")
            self.send_header("Content-Length",str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        def log_message(self,*_): pass
    responder=ThreadingHTTPServer(("127.0.0.1",0),CRLResponder)
    responder_thread=Thread(target=responder.serve_forever,daemon=True)
    responder_thread.start()
    crlport=responder.server_address[1]
    ext.write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\n"
                   "extendedKeyUsage=serverAuth\n"
                   "keyUsage=digitalSignature,keyEncipherment\n"
                   "basicConstraints=critical,CA:FALSE\n"
                   f"crlDistributionPoints=URI:http://127.0.0.1:{crlport}/ca.crl\n")
    def openssl(*args):
        import shutil
        binary=shutil.which("openssl") or (r"C:\Program Files\Git\usr\bin\openssl.exe" if os.name=="nt" else None)
        if not binary:raise RuntimeError("OpenSSL fixture tool unavailable")
        subprocess.run([binary,*args],check=True,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    openssl("req","-x509","-newkey","rsa:3072","-nodes","-days","2",
            "-subj","/CN=Temporary GatewayCore CI CA",
            "-keyout",str(cakey),"-out",str(ca))
    openssl("req","-newkey","rsa:3072","-nodes",
            "-subj","/CN=localhost","-keyout",str(key),"-out",str(csr))
    openssl("x509","-req","-in",str(csr),"-CA",str(ca),"-CAkey",str(cakey),
            "-CAcreateserial","-out",str(leaf),"-days","2","-extfile",str(ext))
    # Supply a real signed, short-lived EMPTY CRL so clients can verify
    # revocation instead of requiring an unsafe "ignore revocation" flag.
    (certdir/"index.txt").write_text("")
    (certdir/"serial").write_text("1000\n")
    (certdir/"crlnumber").write_text("1000\n")
    (certdir/"newcerts").mkdir()
    ca_cfg=certdir/"openssl-ca.cnf"
    ca_cfg.write_text(f"""[ca]
default_ca = CA_default
[CA_default]
dir = "{certdir.as_posix()}"
database = $dir/index.txt
new_certs_dir = $dir/newcerts
certificate = $dir/ca.pem
private_key = $dir/ca.key
serial = $dir/serial
crlnumber = $dir/crlnumber
default_md = sha256
default_crl_days = 2
policy = policy_any
[policy_any]
commonName = supplied
""")
    openssl("ca","-gencrl","-config",str(ca_cfg),"-out",str(certdir/"ca-crl.pem"),
            "-batch")
    openssl("crl","-in",str(certdir/"ca-crl.pem"),"-outform","DER","-out",
            str(certdir/"ca.crl"))
    key.chmod(0o600)
    cakey.chmod(0o600)
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(leaf),str(key))
    mailbox=Mailbox()
    # Use the selector event loop for the disposable Windows SMTP server.
    # Its STARTTLS traffic still uses the same certificates and AUTH policy.
    loop=asyncio.SelectorEventLoop() if os.name=="nt" else asyncio.new_event_loop()
    ctrl=Controller(mailbox,hostname="127.0.0.1",port=port_number,loop=loop,
                    tls_context=context,require_starttls=True,
                    auth_required=True,auth_require_tls=True,
                    authenticator=mailbox.authenticate,ready_timeout=5.0)
    ctrl.start()
    try:
        yield mailbox,ca
    finally:
        print('ADC_FIXTURE_CLEANUP smtp BEGIN',flush=True)
        try:
            ctrl.stop()
            print('ADC_FIXTURE_CLEANUP smtp PASS',flush=True)
        finally:
            responder.shutdown()
            responder.server_close()
            responder_thread.join(timeout=3)
            if responder_thread.is_alive():
                raise RuntimeError('CRL fixture did not stop')
            print('ADC_FIXTURE_CLEANUP crl PASS',flush=True)

def plaintext_mail(message):
    parts=[]
    for part in message.walk():
        if part.get_content_maintype()=="text":
            raw=part.get_payload(decode=True)
            if raw is not None:
                parts.append(raw.decode("utf8","replace"))
    return "\n".join(parts)

def browser_enrollment(appdir, dll, root, mailport, originport, mailbox):
    """Real shipping page, real protected setup gate and actual SMTP receipts.

    Screenshots are of disposable example data only, before entering secrets.
    """
    # Only the browser acceptance workflow requires Playwright; the audit
    # collector imports the SMTP fixture without a browser dependency.
    from playwright.sync_api import sync_playwright, expect

    browser_root = root/"browser-first-run"
    openssl_state(browser_root,originport)
    claim = secrets.token_hex(32).upper()
    claim_file = browser_root/"state"/"first-run-code.txt"
    claim_file.write_text(claim)
    claim_file.chmod(0o600)
    output = Path(os.environ["FIRST_RUN_SCREEN_DIR"]).resolve()
    output.mkdir(parents=True,exist_ok=True)
    previous = os.environ.get("GATEWAYCORE_REQUIRE_SETUP_OTP")
    os.environ["GATEWAYCORE_REQUIRE_SETUP_OTP"]="1"
    try:
        with gateway(appdir,dll,browser_root,port()) as base, sync_playwright() as pw:
            browser=pw.chromium.launch()
            page=browser.new_page(viewport={"width":1280,"height":1000},device_scale_factor=1)
            errors=[]
            page.on("pageerror",lambda error: errors.append(str(error)))
            page.goto(base+"/dashboard",wait_until="domcontentloaded")
            title=page.locator("#first-run-title")
            submit=page.locator("#first-run-submit")
            field=lambda name: page.locator("#first-run-form [name='"+name+"']")
            expect(page.locator("#first-run-screen")).to_be_visible()
            expect(page.locator("#auth-screen")).to_be_hidden()
            expect(title).to_have_text("Authorize this installation")
            expect(page.locator("#first-run-screen [data-organization-name]")).to_have_text("GatewayCore")
            expect(page.locator("#first-run-screen [data-organization-name]")).to_be_visible()
            page.screenshot(path=str(output/"01-authorize.png"),full_page=True)
            field("setupCode").fill("0"*64)
            submit.click()
            expect(page.locator("#first-run-message")).to_contain_text("invalid")
            field("setupCode").fill(claim)
            submit.click()
            expect(title).to_have_text("Connect company email")
            page.screenshot(path=str(output/"02-company-email.png"),full_page=True)
            field("from").fill("noreply@example.invalid")
            field("email").fill("verification@example.invalid")
            field("host").fill("127.0.0.1")
            field("port").fill(str(mailport))
            field("username").fill(MAIL_USER)
            field("smtpPassword").fill(MAIL_PASSWORD)
            before=len(mailbox.messages)
            submit.click()
            expect(title).to_have_text("Verify sender delivery",timeout=20000)
            check(len(mailbox.messages)==before+1,"browser sender message received by real relay")
            page.screenshot(path=str(output/"03-sender-otp.png"),full_page=True)
            code=re.findall(r"\b[0-9]{6}\b",plaintext_mail(mailbox.messages[-1]))[0]
            field("code").fill(code)
            submit.click()
            expect(title).to_have_text("Register your email")
            page.screenshot(path=str(output/"04-administrator-email.png"),full_page=True)
            field("email").fill("browser-admin@example.invalid")
            submit.click()
            expect(title).to_have_text("Verify your email",timeout=20000)
            check(len(mailbox.messages)==before+2,"browser administrator registration message received")
            page.screenshot(path=str(output/"05-administrator-otp.png"),full_page=True)
            code=re.findall(r"\b[0-9]{6}\b",plaintext_mail(mailbox.messages[-1]))[0]
            field("code").fill(code)
            submit.click()
            expect(title).to_have_text("Create administrator")
            page.screenshot(path=str(output/"06-create-password.png"),full_page=True)
            field("username").fill("browser_first_admin")
            field("password").fill(ADMIN_PASSWORD)
            field("confirmPassword").fill("Not-the-same-password!")
            submit.click()
            expect(page.locator("#first-run-message")).to_contain_text("Passwords do not match")
            check(not (browser_root/"state"/"admin-users.json").exists(),"mismatch does not create account")
            field("confirmPassword").fill(ADMIN_PASSWORD)
            submit.click()
            expect(page.locator("#privacy-screen")).to_be_visible(timeout=20000)
            page.screenshot(path=str(output/"07-privacy.png"),full_page=True)
            page.locator("#privacy-accept").click()
            expect(page.locator("#app-shell")).to_be_visible()
            expect(page.locator("#user-badge")).to_contain_text("browser_first_admin")
            page.locator('button.nav[data-view="setup"]').click()
            expect(page.locator("#content")).to_contain_text("Start with a website")
            page.screenshot(path=str(output/"08-start-here.png"),full_page=True)
            # A separate browser context must prove mailbox ownership before
            # account creation. Neither issuer nor screenshots receive secrets.
            nav=page.locator('button.nav[data-view="users"]')
            nav.locator('xpath=ancestor::details').locator('summary').click()
            nav.click()
            expect(page.locator('[data-action="invite-add"]')).to_be_visible()
            page.locator('[data-action="invite-add"]').click()
            expect(page.locator('#modal-title')).to_have_text('Invite employee')
            expect(page.locator('#f-role option')).to_have_count(2)
            page.screenshot(path=str(output/"09-invite-employee.png"),full_page=True)
            page.locator('#f-username').fill('new_employee')
            page.locator('#f-email').fill('new-employee@example.invalid')
            page.locator('#f-role').select_option('Operator')
            before=len(mailbox.messages)
            page.locator('#confirm').click()
            expect(page.locator('#content')).to_contain_text('new_employee',timeout=20000)
            check(len(mailbox.messages)==before+1,"employee invite delivered through verified real STARTTLS relay")
            invite=re.findall(r"\b[A-F0-9]{64}\b",plaintext_mail(mailbox.messages[-1]))[0]
            check(invite not in page.locator('#content').inner_text(),"invite credential never returned in administrator panel")
            check('new_employee' not in (browser_root/"state"/"admin-users.json").read_text(),"invitation does not create an account")
            # An authenticated administrator cannot redeem another person's
            # invitation; the privileged role cannot be assigned in this path.
            check(page.evaluate("""async code => (await fetch('/admin/api/employee-invitation/redeem',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'verify',code})})).status""",invite)==403,"authenticated session cannot redeem invitation")
            check(page.evaluate("""async () => {const s=await (await fetch('/admin/api/session')).json();return (await fetch('/admin/api/users/invitations',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':s.csrf},body:JSON.stringify({username:'bad_admin',email:'bad@example.invalid',role:'Administrator'})})).status}""")==400,"invitation cannot assign Administrator")
            employee=browser.new_page(viewport={"width":1280,"height":1000},device_scale_factor=1)
            employee.on("pageerror",lambda error:errors.append(str(error)))
            employee.goto(base+"/dashboard",wait_until="domcontentloaded")
            expect(employee.locator("#employee-invitation")).to_be_visible()
            employee.locator("#employee-invitation summary").click()
            page.screenshot(path=str(output/"10-pending-invitation.png"),full_page=True)
            employee.screenshot(path=str(output/"11-accept-invitation.png"),full_page=True)
            check(employee.evaluate("""async () => (await fetch('/admin/api/users/invitations',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:'bad_user',email:'bad@example.invalid',role:'Operator'})})).status""")==401,"unauthenticated user cannot issue invitations")
            check(employee.evaluate("""async code => (await fetch('/admin/api/employee-invitation/redeem',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'finish',code,password:'Invalid-early-password!'})})).status""",invite)==400,"password creation blocked before email verification")
            employee.locator("#employee-invitation-code").fill("0"*64)
            employee.locator("#employee-invitation-submit").click()
            expect(employee.locator("#employee-invitation-message")).to_contain_text("invalid")
            employee.locator("#employee-invitation-code").fill(invite)
            employee.locator("#employee-invitation-submit").click()
            expect(employee.locator("#employee-invitation-password-fields")).to_be_visible()
            check(employee.evaluate("""async code => (await fetch('/admin/api/employee-invitation/redeem',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'verify',code})})).status""",invite)==400,"emailed invitation cannot be replayed after verification")
            employee.screenshot(path=str(output/"12-employee-password.png"),full_page=True)
            employee_password="Employee-browser-password-2026!"
            employee.locator("#employee-invitation-password").fill(employee_password)
            employee.locator("#employee-invitation-confirm").fill("Mismatch-password-2026!")
            employee.locator("#employee-invitation-submit").click()
            expect(employee.locator("#employee-invitation-message")).to_contain_text("Passwords do not match")
            check('new_employee' not in (browser_root/"state"/"admin-users.json").read_text(),"mismatched password does not create employee")
            employee.locator("#employee-invitation-confirm").fill(employee_password)
            employee.locator("#employee-invitation-submit").click()
            expect(employee.locator("#employee-invitation-message")).to_contain_text("Account created")
            check(employee.evaluate("""async () => (await (await fetch('/admin/api/session')).json()).authenticated""")==False,"invitation redemption does not bypass login")
            employee.locator("#auth-username").fill("new_employee")
            employee.locator("#auth-password").fill(employee_password)
            before=len(mailbox.messages)
            employee.locator("#auth-submit").click()
            expect(employee.locator("#auth-otp-row")).to_be_visible(timeout=20000)
            check(len(mailbox.messages)==before+1,"employee sign-in still requires delivered OTP")
            employee.locator("#auth-otp").fill(re.findall(r"\b[0-9]{6}\b",plaintext_mail(mailbox.messages[-1]))[0])
            employee.locator("#auth-submit").click()
            expect(employee.locator("#privacy-screen")).to_be_visible()
            employee.locator("#privacy-accept").click()
            expect(employee.locator("#user-badge")).to_contain_text("new_employee · Operator")
            check(employee.evaluate("""async () => {const s=await (await fetch('/admin/api/session')).json();return (await fetch('/admin/api/users/invitations',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':s.csrf},body:JSON.stringify({username:'bad_user',email:'bad@example.invalid',role:'Viewer'})})).status}""")==403,"operator cannot invite users")
            employee.close()
            # Revocation must invalidate a delivered credential without
            # modifying an existing account or accepting a replay.
            page.locator('[data-action="invite-add"]').click()
            page.locator('#f-username').fill('revoked_employee')
            page.locator('#f-email').fill('revoked@example.invalid')
            page.locator('#confirm').click()
            expect(page.locator('#content')).to_contain_text('revoked_employee',timeout=20000)
            revoked=re.findall(r"\b[A-F0-9]{64}\b",plaintext_mail(mailbox.messages[-1]))[0]
            page.once("dialog",lambda dialog:dialog.accept())
            page.locator('[data-action="invite-revoke"]').last.click()
            expect(page.locator('#content')).not_to_contain_text('revoked_employee')
            outsider=browser.new_page()
            outsider.goto(base+"/dashboard",wait_until="domcontentloaded")
            check(outsider.evaluate("""async code => (await fetch('/admin/api/employee-invitation/redeem',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'verify',code})})).status""",revoked)==400,"revoked invitation cannot be redeemed")
            outsider.close()
            check(not claim_file.exists(),"browser enrollment consumes local claim")
            check(not errors,"no browser JavaScript exceptions during first-run enrollment")
            browser.close()
    finally:
        if previous is None: os.environ.pop("GATEWAYCORE_REQUIRE_SETUP_OTP",None)
        else: os.environ["GATEWAYCORE_REQUIRE_SETUP_OTP"]=previous

def acceptance(root:Path):
    appdir=(Path(__file__).resolve().parents[2]/"control-center").resolve()
    dll=appdir/"bin"/"Release"/"net10.0"/"GatewayCoreYarp.dll"
    if not dll.is_file():
        raise AssertionError("Build shipping Control Center before running acceptance")
    gatewayport,mailport,originport=port(),port(),port()
    openssl_state(root,originport)
    with local_smtp(root,mailport) as (mailbox,ca):
        # Probe the fixture with a strict, real Python STARTTLS SMTP client
        # first. This distinguishes fixture defects from product defects.
        with smtplib.SMTP("127.0.0.1",mailport,timeout=8) as client:
            client.ehlo()
            client.starttls(context=ssl.create_default_context(cafile=str(ca)))
            client.ehlo()
            client.login(MAIL_USER,MAIL_PASSWORD)
            check(True,"independent strict client validates TLS and AUTH on local SMTP")
        # .NET reads platform trust; the disposable Ubuntu runner temporarily
        # trusts ONLY our freshly generated CI CA. No certificate bypass.
        # This MUST never run on a user's workstation or physical server.
        trust=Path("/usr/local/share/ca-certificates/gatewaycore-e2e-local.crt")
        subprocess.run(["sudo","install","-m","0644",str(ca),str(trust)],check=True)
        subprocess.run(["sudo","update-ca-certificates"],check=True,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        previous=os.environ.get("SSL_CERT_FILE")
        os.environ["SSL_CERT_FILE"]=str(ca)
        try:
            with gateway(appdir,dll,root,gatewayport) as base:
                admin=Client(base)
                admin.bootstrap("mail_admin",ADMIN_PASSWORD,"admin@example.invalid")
                admin.request("GET","/admin/api/mail")
                config={
                    "enabled":False,"host":"127.0.0.1","port":mailport,
                    "from":"admin@example.invalid","username":MAIL_USER,
                    "password":MAIL_PASSWORD,"startTls":True
                }
                admin.request("POST","/admin/api/mail",config)
                saved=admin.request("GET","/admin/api/mail")
                check(saved["passwordConfigured"] and not saved["enabled"],
                      "SMTP settings saved with encrypted credential and OTP disabled")
                raw=(root/"state"/"mail-settings.json").read_text()
                check(MAIL_PASSWORD not in raw and MAIL_USER in raw,
                      "SMTP credential encrypted at rest in protected production-mode state")
                # This exercises .NET SmtpClient, authenticated STARTTLS,
                # platform chain/name validation and actual message receipt.
                tested=admin.request("POST","/admin/api/mail/test",{})
                check(tested["tested"] and len(mailbox.messages)==1,
                      "real STARTTLS SMTP delivery accepted and captured by CI mailbox")
                check(mailbox.auth_calls>0,"authenticated SMTP sent after STARTTLS")
                check("SMTP test" in mailbox.messages[-1]["Subject"],
                      "SMTP test message delivered with expected subject")
                # Existing encrypted credential retained; fingerprint must match
                config["password"]=""
                config["enabled"]=True
                admin.request("POST","/admin/api/mail",config)
                check(admin.request("GET","/admin/api/mail")["enabled"],
                      "verified SMTP allows OTP only with same settings")
                admin.request("POST","/admin/api/logout",{})
                request=admin.request("POST","/admin/api/login",{
                    "username":"mail_admin","password":ADMIN_PASSWORD,"provider":"local"})
                check(request.get("otpRequired") and len(mailbox.messages)==2,
                      "login requests real email OTP after authenticated STARTTLS delivery")
                check("sign-in code" in mailbox.messages[-1]["Subject"],
                      "OTP message delivered with expected subject")
                content=plaintext_mail(mailbox.messages[-1])
                codes=re.findall(r"\b[0-9]{6}\b",content)
                check(len(codes)==1,"captured exactly one 6-digit test OTP")
                admin.request("POST","/admin/api/login/verify",{
                    "challengeId":request["challengeId"],"code":"999999" if codes[0]!="999999" else "000000"
                },expect=401)
                admin.request("POST","/admin/api/login/verify",{
                    "challengeId":request["challengeId"],"code":codes[0]
                })
                check(admin.session()["authenticated"],
                      "correct 6-digit OTP completes real cookie login after wrong-code rejection")
                # A second isolated gateway exercises the installed first-run
                # contract using the same real authenticated STARTTLS relay.
                enrollment_root = root/"first-run"
                openssl_state(enrollment_root,originport)
                claim = secrets.token_hex(32).upper()
                claim_path = enrollment_root/"state"/"first-run-code.txt"
                claim_path.write_text(claim)
                claim_path.chmod(0o600)
                previous_required = os.environ.get("GATEWAYCORE_REQUIRE_SETUP_OTP")
                os.environ["GATEWAYCORE_REQUIRE_SETUP_OTP"]="1"
                try:
                    with gateway(appdir,dll,enrollment_root,port()) as setup_base:
                        first = Client(setup_base)
                        check(first.session()["setupRequired"],"installed enrollment is required")
                        first.request("POST","/admin/api/bootstrap",{"username":"first_admin","password":ADMIN_PASSWORD,"email":"first@example.invalid"},expect=409)
                        endpoint="/admin/api/bootstrap/setup"
                        def post(action,**kwargs):
                            return first.request("POST",endpoint,{"action":action,"setupCode":claim,**kwargs})
                        first.request("POST",endpoint,{"action":"unlock","setupCode":"invalid"},expect=403)
                        check(post("unlock")["authorized"],"local claim authorizes initial setup")
                        initial_messages=len(mailbox.messages)
                        sender=post("sender",email="verification@example.invalid",mail={
                            "enabled":True,"host":"127.0.0.1","port":mailport,"from":"noreply@example.invalid",
                            "username":MAIL_USER,"password":MAIL_PASSWORD,"startTls":True})
                        flow=sender["flowId"]
                        check(len(mailbox.messages)==initial_messages+1,"sender verification delivered over authenticated STARTTLS")
                        check("sender verification code" in mailbox.messages[-1]["Subject"],"first message verifies sender delivery")
                        check(not (enrollment_root/"state"/"mail-settings.json").exists(),"unverified sender not persisted")
                        first.request("POST",endpoint,{"action":"finish","setupCode":claim,"flowId":flow,"username":"first_admin","password":ADMIN_PASSWORD},expect=409)
                        code=re.findall(r"\b[0-9]{6}\b",plaintext_mail(mailbox.messages[-1]))[0]
                        first.request("POST",endpoint,{"action":"verify-sender","setupCode":claim,"flowId":flow,"code":"000000" if code!="000000" else "111111"},expect=401)
                        check(post("verify-sender",flowId=flow,code=code)["verified"],"sender receipt verified")
                        post("administrator",flowId=flow,email="first@example.invalid")
                        check(len(mailbox.messages)==initial_messages+2,"separate administrator registration code delivered")
                        code=re.findall(r"\b[0-9]{6}\b",plaintext_mail(mailbox.messages[-1]))[0]
                        first.request("POST",endpoint,{"action":"finish","setupCode":claim,"flowId":flow,"username":"first_admin","password":ADMIN_PASSWORD},expect=409)
                        check(post("verify-admin",flowId=flow,code=code)["verified"],"administrator email verified")
                        check(not (enrollment_root/"state"/"admin-users.json").exists(),"no user exists before password creation")
                        check(post("finish",flowId=flow,username="first_admin",password=ADMIN_PASSWORD)["authenticated"],"verified registration created administrator")
                        check(first.session()["initialized"] and not first.session()["setupRequired"],"initial enrollment completed")
                        check(not claim_path.exists(),"one-time local claim consumed")
                        first.request("POST",endpoint,{"action":"unlock","setupCode":claim},expect=409)
                        saved=first.request("GET","/admin/api/mail")
                        check(saved["enabled"] and saved["deliveryVerified"],"verified sender and login OTP persisted")
                        raw=(enrollment_root/"state"/"mail-settings.json").read_text()
                        check(MAIL_PASSWORD not in raw,"first-run mail credentials encrypted at rest")
                        first.request("POST","/admin/api/logout",{})
                        login=first.request("POST","/admin/api/login",{"username":"first_admin","password":ADMIN_PASSWORD,"provider":"local"})
                        check(login["otpRequired"],"new administrator requires OTP on subsequent login")
                        code=re.findall(r"\b[0-9]{6}\b",plaintext_mail(mailbox.messages[-1]))[0]
                        first.request("POST","/admin/api/login/verify",{"challengeId":login["challengeId"],"code":code})
                        check(first.session()["authenticated"],"first-run administrator completes normal OTP sign-in")
                finally:
                    if previous_required is None: os.environ.pop("GATEWAYCORE_REQUIRE_SETUP_OTP",None)
                    else: os.environ["GATEWAYCORE_REQUIRE_SETUP_OTP"]=previous_required
                browser_enrollment(appdir,dll,root,mailport,originport,mailbox)
                return {"firstRunBrowser":"pass","firstRunEnrollment":"pass","smtpStartTls":"pass","smtpAuthentication":"pass",
                        "smtpCertificateValidation":"pass",
                        "smtpDeliveryLocalCI":"pass","otpSignIn":"pass",
                        "externalZohoDelivery":"NOT VERIFIED"}
        finally:
            if previous is None:
                os.environ.pop("SSL_CERT_FILE",None)
            else:
                os.environ["SSL_CERT_FILE"]=previous
            subprocess.run(["sudo","rm","-f",str(trust)],check=True)
            subprocess.run(["sudo","update-ca-certificates"],check=True,
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def main():
    if os.environ.get("CI")!="true" or os.environ.get("GITHUB_ACTIONS")!="true":
        raise SystemExit("Refusing SMTP E2E outside disposable GitHub Actions CI")
    with tempfile.TemporaryDirectory(prefix="gatewaycore-smtp-test-") as td:
        report=acceptance(Path(td))
    print("SMTP_E2E "+json.dumps(report,sort_keys=True),flush=True)

if __name__=="__main__":
    main()
