#!/usr/bin/env python3
"""Real three-member etcd with pinned mTLS and actual commercial fleet rollout.
Persistent CAS ownership is tested across independent processes and partitions.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from real_quorum import certs, docker, open_port, post, EtcdHttpError

ROOT=Path(__file__).resolve().parents[2]
IMAGE=os.environ["ETCD_IMAGE"]
assert os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
assert IMAGE.startswith("quay.io/coreos/etcd@sha256:") and len(IMAGE.rsplit(":",1)[1])==64
fixture=Path(os.environ["GC_FLEET_QUORUM_DLL"])
assert fixture.is_file()
def run(*args,env=None,ok=True):
    r=subprocess.run(["dotnet",str(fixture),*map(str,args)],env=env,text=True,capture_output=True,timeout=30)
    if (r.returncode==0)!=ok:raise AssertionError(r.stdout+r.stderr)
    return r.stdout.strip()
with tempfile.TemporaryDirectory(prefix="gc-fleet-raft-") as tmp:
    root=Path(tmp)
    root.chmod(0o700)
    ca,ids=certs(root/"certs",("vip-successor","http-root"),no_cn=("http-root",))
    label=secrets.token_hex(8)
    network="gc-fleet-raft-"+label
    containers=[]
    ports=[open_port() for _ in range(3)]
    while len(set(ports))!=3:ports=[open_port() for _ in range(3)]
    try:
        docker("network","create",network)
        peers=",".join(f"ci{i}=http://ci{i}:2380" for i in (1,2,3))
        for i in (1,2,3):
            name="ci"+str(i);container=network+"-"+name
            data=root/name;data.mkdir(mode=0o700)
            docker("run","-d","--rm","--name",container,"--network",network,"--network-alias",name,
                "--user",f"{os.geteuid()}:{os.getegid()}","--cap-drop","ALL","--security-opt","no-new-privileges",
                "--pids-limit","128","--memory","512m","-v",str(root/"certs")+":/certs:ro","-v",str(data)+":/data",
                "-p",f"127.0.0.1:{ports[i-1]}:2379",IMAGE,"/usr/local/bin/etcd","--name="+name,"--data-dir=/data",
                "--listen-client-urls=https://0.0.0.0:2379","--advertise-client-urls=https://"+name+":2379",
                "--listen-peer-urls=http://0.0.0.0:2380","--initial-advertise-peer-urls=http://"+name+":2380",
                "--initial-cluster="+peers,"--initial-cluster-state=new","--initial-cluster-token="+label,
                "--cert-file=/certs/"+name+".pem","--key-file=/certs/"+name+".key","--trusted-ca-file=/certs/ca.pem",
                "--client-cert-auth=true")
            containers.append(container)
        writer_cert,writer_key,_=ids["writer"]
        probe=base64.b64encode(b"/gatewaycore/ci/probe").decode("ascii")
        endpoints=[];cluster=None
        for i,port in enumerate(ports,1):
            for _ in range(45):
                try:
                    h=post(("127.0.0.1",port),("/v3/kv/range",{"key":probe,"serializable":False}),ca,writer_cert,writer_key)["header"]
                    break
                except Exception:time.sleep(.5)
            else:raise AssertionError("Raft not ready")
            cluster=cluster or str(h["cluster_id"])
            assert cluster==str(h["cluster_id"])
            endpoints.append({"url":f"https://127.0.0.1:{port}/","leafSha256":ids["ci"+str(i)][2],"memberId":str(h["member_id"])})
        assert len({x["memberId"] for x in endpoints})==3
        scope=hashlib.sha256(b"engine-ci\nci\nci").hexdigest().upper()
        def config(role,overrides=None):
            cert,key,_=ids[role]
            p=root/(role+".json")
            doc={"scope":scope,"clusterId":cluster,"caFile":ca,"certFile":cert,"keyFile":key,"endpoints":endpoints}
            if overrides:doc.update(overrides)
            p.write_text(json.dumps(doc));p.chmod(0o600)
            return p
        writer=config("writer");reader=config("reader")
        if os.environ.get("GC_ADC_IDENTITY_QUORUM_ONLY")=="true":
            # Disposable independent identity fixture left by the hosted
            # role test. Use exactly the same real pinned mTLS members.
            def fence_snapshot():
                result=post(("127.0.0.1",ports[0]),("/v3/kv/range",{
                    "key":base64.b64encode(b"/gatewaycore/").decode(),
                    "range_end":base64.b64encode(b"/gatewaycore0").decode(),
                    "serializable":False}),ca,writer_cert,writer_key)
                return result.get("kvs",[])
            def deployment(mode,source=writer):
                r=subprocess.run(["sudo","--preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,DOTNET_ROOT,PATH",
                    sys.executable,str(ROOT/"tests/AdcNative/deployment_identity_quorum.py"),mode,str(source)],
                    check=True,timeout=180,text=True,capture_output=True)
                print(r.stdout,flush=True)
                return r.stdout
            before=fence_snapshot()
            evidence=deployment("commission")
            assert fence_snapshot()==before,"independent identity commissioning changed Raft state"
            scopes=[line.split(" ")[1] for line in evidence.splitlines() if line.startswith("ADC_DEPLOYMENT_QUORUM_SCOPE ")]
            assert len(scopes)==1 and len(scopes[0])==64 and all(c in "0123456789ABCDEF" for c in scopes[0])
            # A malformed record in the legacy namespace must not affect the
            # new controller; the same record in its exact deployment namespace
            # must cause a refusal. Both one-shot records are fixture-owned.
            def inject_and_check(prefix,mode):
                key=base64.b64encode((prefix+scopes[0]).encode()).decode()
                assert not post(("127.0.0.1",ports[0]),("/v3/kv/range",{"key":key,"serializable":False}),ca,writer_cert,writer_key).get("kvs")
                post(("127.0.0.1",ports[0]),("/v3/kv/put",{"key":key,"value":base64.b64encode(b"\x00").decode()}),ca,writer_cert,writer_key)
                try:
                    deployment(mode)
                finally:
                    post(("127.0.0.1",ports[0]),("/v3/kv/deleterange",{"key":key}),ca,writer_cert,writer_key)
                assert fence_snapshot()==before,"unexpected Raft state after isolated namespace probe"
            inject_and_check("/gatewaycore/commercial-fleet/v1/","verify")
            inject_and_check("/gatewaycore/adc-deployment/v1/","namespace-refusal")
            deployment("verify")
            print("ADC_DEPLOYMENT_QUORUM_NAMESPACE_ISOLATION_PASS",flush=True)
            paused=[]
            try:
                for container in containers[-2:]:
                    docker("pause",container);paused.append(container)
                deployment("partition")
            finally:
                for container in reversed(paused):docker("unpause",container)
            deadline=time.monotonic()+30
            while True:
                try:
                    assert fence_snapshot()==before
                    break
                except Exception:
                    if time.monotonic()>=deadline:raise
                    time.sleep(1)
            deployment("verify")
            assert fence_snapshot()==before,"independent read-only quorum verification changed Raft state"
            print("ADC_DEPLOYMENT_IDENTITY_REAL_RAFT_PARTITION_REFUSAL_PASS",flush=True)

            # Keep every previous mTLS-only scenario above. Now independently
            # enable actual etcd server-side auth on the disposable cluster.
            # The root secret never enters the product commissioning store,
            # subprocess arguments, or logs. Reader and writer have separate
            # generated passwords and exact scoped roles.
            independent_scope=scopes[0]
            namespace="/gatewaycore/adc-deployment/v1/"+independent_scope
            def b64(value):return base64.b64encode(value.encode("ascii")).decode("ascii")
            credentials={}
            root_password=secrets.token_hex(32).upper()
            auth_enabled=False
            def api(route,payload,role=None,token=None,port=None):
                cert,key,_=ids["deployment-"+role] if role else ids["http-root"]
                return post(("127.0.0.1",port or ports[0]),(route,payload),ca,cert,key,token)
            def authenticate(name,password,certificate_role,port=None):
                return api("/v3/auth/authenticate",{"name":name,"password":password},certificate_role,port=port)["token"]
            def await_auth_enabled():
                # AuthEnable is a Raft change. A different member can return
                # the explicit "auth not enabled" precondition until it has
                # applied the change. No retry of invalid credentials,
                # permission denials, unknown errors, or mutation requests.
                deadline=time.monotonic()+20
                for port in ports:
                    while True:
                        try:
                            token=authenticate("root",root_password,None,port)
                            status=api("/v3/auth/status",{},token=token,port=port)
                            assert status.get("enabled") is True
                            break
                        except EtcdHttpError as error:
                            if error.reason!="auth-not-enabled" or time.monotonic()>=deadline:
                                raise AssertionError(f"Etcd auth bootstrap refused: HTTP {error.status}, gRPC {error.grpc_code}, {error.reason}") from None
                            time.sleep(.25)
                print("ADC_DEPLOYMENT_RAFT_AUTH_ENABLED_ALL_MEMBERS",flush=True)
            def admin(route,payload):
                token=authenticate("root",root_password,None) if auth_enabled else None
                return api(route,payload,token=token)
            admin("/v3/auth/role/add",{"name":"root"})
            admin("/v3/auth/user/add",{"name":"root","password":root_password})
            admin("/v3/auth/user/grant",{"user":"root","role":"root"})
            for access,grant in (("reader","READ"),("writer","READWRITE")):
                name="gc-adc-"+base64.urlsafe_b64encode(bytes.fromhex(independent_scope)).decode("ascii").rstrip("=")+"-"+access
                # Exact scoped OU, no CN: authenticated HTTP gateway requires
                # token authentication, not native-gRPC CN authentication.
                cert_dir=root/"certs"
                cert_key=cert_dir/(name+".key");cert_csr=cert_dir/(name+".csr");cert_pem=cert_dir/(name+".pem")
                cert_ext=cert_dir/(name+".ext")
                cert_ext.write_text("extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature,keyEncipherment\n",encoding="ascii")
                subprocess.run(["openssl","req","-new","-nodes","-newkey","rsa:2048","-subj","/OU="+name,
                    "-keyout",str(cert_key),"-out",str(cert_csr)],check=True,capture_output=True,timeout=30)
                subprocess.run(["openssl","x509","-req","-in",str(cert_csr),"-CA",ca,"-CAkey",str(cert_dir/"ca.key"),
                    "-CAcreateserial","-out",str(cert_pem),"-days","1","-sha256","-extfile",str(cert_ext)],
                    check=True,capture_output=True,timeout=30)
                cert_key.chmod(0o600)
                ids["deployment-"+access]=(str(cert_pem),str(cert_key),"")
                password=secrets.token_hex(32).upper()
                auth_file=root/("deployment-"+access+"-auth.json")
                auth_file.write_text(json.dumps({"access":access,"password":password}));auth_file.chmod(0o600)
                credentials[access]=(name,password,auth_file)
                admin("/v3/auth/role/add",{"name":name})
                admin("/v3/auth/user/add",{"name":name,"password":password})
                admin("/v3/auth/user/grant",{"user":name,"role":name})
                for key_name,end in ((namespace,""),(namespace+"/completed/",namespace+"/completed0")):
                    permission={"permType":grant,"key":b64(key_name)}
                    if end:permission["range_end"]=b64(end)
                    admin("/v3/auth/role/grant",{"name":name,"perm":permission})
            admin("/v3/auth/enable",{})
            auth_enabled=True
            # Assert the original nonempty-CN certificate actually produces
            # the upstream HTTP gateway rejection before the corrected path.
            try:
                post(("127.0.0.1",ports[0]),("/v3/auth/authenticate",{"name":"root","password":root_password}),ca,writer_cert,writer_key)
                raise AssertionError("Nonempty client CN unexpectedly accepted by authenticated gateway")
            except EtcdHttpError as error:
                assert error.status==400 and error.reason=="gateway-client-cn-rejected"
            await_auth_enabled()
            def privileged_snapshot():
                return admin("/v3/kv/range",{"key":b64("/gatewaycore/"),"range_end":b64("/gatewaycore0"),
                                            "serializable":False}).get("kvs",[])
            assert privileged_snapshot()==before
            configs={}
            for access in ("reader","writer"):
                p=root/("deployment-"+access+".json")
                original=json.loads((writer if access=="writer" else reader).read_text())
                original.update(scope=independent_scope,certFile=ids["deployment-"+access][0],keyFile=ids["deployment-"+access][1])
                p.write_text(json.dumps(original));p.chmod(0o600)
                configs[access]=p
            shipping_source=root/"authorized-shipping.json"
            shipping_source.write_text(json.dumps(dict(json.loads(configs["writer"].read_text()),
                authFile=str(credentials["writer"][2]))));shipping_source.chmod(0o600)
            deployment("authority-commission",shipping_source)
            assert privileged_snapshot()==before,"authority import mutated the Raft fence"
            protected_fixture=ROOT/"tests/OfflineLicensing/bin/Release/net10.0/OfflineLicensing.dll"
            assert protected_fixture.is_file()
            def command_for(access,operation,tx,epoch):
                if access=="writer":
                    return ["sudo","--preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,DOTNET_ROOT,PATH",
                        "dotnet",str(protected_fixture),"--ci-protected-deployment-fence",operation,tx,str(epoch)]
                return ["dotnet",str(fixture),"--deployment-authorized",str(configs[access]),
                    str(credentials[access][2]),operation,tx,str(epoch)]
            def authorized_call(access,operation,tx="rollout_"+"A"*24,epoch=0,ok=True):
                result=subprocess.run(command_for(access,operation,tx,epoch),capture_output=True,text=True,timeout=90)
                if ok:
                    assert result.returncode==0,("authorized fencing refusal",operation,result.stderr)
                else:
                    assert result.returncode==1 and "Deployment authority refused:" in result.stderr,"expected fencing refusal"
                return result.stdout.strip()
            def denied(route,payload,access=None):
                token=authenticate(*credentials[access][:2],access) if access else None
                try:
                    api(route,payload,access,token)
                except RuntimeError as error:
                    assert str(error) in (("etcd-http-400","etcd-http-401","etcd-http-403") if access is None else ("etcd-http-403",)),"unexpected privilege test response"
                else:raise AssertionError("server granted an unauthorized request")
            # Direct API checks prove actual server enforcement independently
            # of the application's read-only flags.
            denied("/v3/kv/range",{"key":b64(namespace)})
            denied("/v3/kv/put",{"key":b64(namespace),"value":b64("unauthorized")},"reader")
            denied("/v3/kv/deleterange",{"key":b64(namespace)},"reader")
            for foreign in ("/gatewaycore/commercial-fleet/v1/"+independent_scope,namespace+"0"):
                denied("/v3/kv/range",{"key":b64(foreign)},"writer")
                denied("/v3/kv/put",{"key":b64(foreign),"value":b64("unauthorized")},"writer")
            assert privileged_snapshot()==before
            authorized_call("reader","verify")
            authorized_call("reader","acquire",ok=False)

            # Verify the exact controller store and real scoped writer alone
            # before stressing acquisition, and prove a read-only transaction
            # can compare the two authorized keys at the server.
            authorized_call("writer","verify")
            print("ADC_DEPLOYMENT_PROTECTED_WRITER_AVAILABILITY_PASS",flush=True)
            tx1="rollout_"+"A"*24;tx2="rollout_"+"B"*24
            token=authenticate(*credentials["writer"][:2],"writer")
            comparison=api("/v3/kv/txn",{"compare":[{"key":b64(namespace),"result":"EQUAL","target":"CREATE","create_revision":"0"},
                {"key":b64(namespace+"/completed/"+tx1),"result":"EQUAL","target":"CREATE","create_revision":"0"}],"success":[],"failure":[]}, "writer",token)
            assert comparison.get("succeeded") is True,"etcd scoped read-only CAS comparison refused"
            assert privileged_snapshot()==before
            print("ADC_DEPLOYMENT_SERVER_SCOPED_CAS_COMPARE_PASS",flush=True)
            # Different processes contend for a persistent CAS fence. Keep
            # the winner's exact epoch, simulate partition, recover and release.
            def contender(tx):
                result=subprocess.run(command_for("writer","acquire",tx,0),capture_output=True,text=True,timeout=90)
                return tx,result
            with ThreadPoolExecutor(max_workers=2) as executor:
                attempts=list(executor.map(contender,(tx1,tx2)))
            if sorted(result.returncode for _,result in attempts)!=[0,1]:
                # Safe fixture diagnostics: do not log raw subprocess output
                # or arbitrary etcd values. Preserve the one-winner assertion.
                import re
                def outcome(result):
                    detail=result.stderr.strip()
                    return detail if re.fullmatch(r"Deployment authority refused: [A-Za-z]+ (protected-store|approval-pin|manifest-pin|open-writer|quorum-operation) [a-z-]+",detail) else "unclassified"
                owner=admin("/v3/kv/range",{"key":b64(namespace),"serializable":False}).get("kvs",[])
                observed=("none" if not owner else "first" if len(owner)==1 and owner[0]["value"]==b64(tx1) else
                    "second" if len(owner)==1 and owner[0]["value"]==b64(tx2) else "unexpected")
                raise AssertionError(("expected exactly one authenticated CAS winner",[(r.returncode,outcome(r)) for _,r in attempts],observed))
            tx,epoch=next((tx,int(result.stdout.strip())) for tx,result in attempts if result.returncode==0)
            other=tx2 if tx==tx1 else tx1
            authorized_call("reader","assert",tx,epoch)
            authorized_call("reader","assert",other,epoch,ok=False)
            authorized_call("reader","release",tx,epoch,ok=False)
            authorized_call("writer","release",other,epoch,ok=False)
            authorized_call("writer","release",tx,epoch+1,ok=False)
            assert int(authorized_call("writer","recover",tx))==epoch
            paused=[]
            try:
                for container in containers[-2:]:
                    docker("pause",container);paused.append(container)
                authorized_call("writer","acquire",other,epoch,ok=False)
                authorized_call("writer","release",tx,epoch,ok=False)
                authorized_call("reader","assert",tx,epoch,ok=False)
            finally:
                for container in reversed(paused):docker("unpause",container)
            deadline=time.monotonic()+30
            while True:
                try:
                    assert privileged_snapshot()
                    break
                except Exception:
                    if time.monotonic()>=deadline:raise
                    time.sleep(1)
            authorized_call("reader","assert",tx,epoch)
            assert int(authorized_call("writer","recover",tx))==epoch
            authorized_call("writer","release",tx,epoch)
            authorized_call("writer","release",tx,epoch) # exact receipt recovery
            authorized_call("writer","wrong-outcome",tx,epoch,ok=False)
            authorized_call("writer","acquire",tx,epoch,ok=False)
            successor=int(authorized_call("writer","acquire",other,epoch))
            assert successor>epoch
            authorized_call("writer","release",tx,epoch) # cannot delete successor
            authorized_call("reader","assert",other,successor)
            authorized_call("writer","release",other,successor)
            after=privileged_snapshot()
            assert {row["key"] for row in after}=={b64(namespace+"/completed/"+tx),b64(namespace+"/completed/"+other)}
            assert set(base64.b64decode(row["value"]).decode("ascii") for row in after)=={
                tx+":"+str(epoch)+":rolled-back",other+":"+str(successor)+":rolled-back"}
            # Misconfiguration is fail-closed even for a valid token and
            # genuine majority. Restore only the disposable fixture grant.
            writer_name=credentials["writer"][0]
            extra=namespace+"0"
            admin("/v3/auth/role/grant",{"name":writer_name,"perm":{"permType":"READ","key":b64(extra)}})
            try:
                deployment("authority-permission-refusal",shipping_source)
                authorized_call("writer","verify",ok=False)
            finally:
                admin("/v3/auth/role/revoke",{"role":writer_name,"key":b64(extra)})
            deployment("authority-verify",shipping_source)
            authorized_call("writer","verify")
            assert privileged_snapshot()==after
            # Authentication disabled must not silently fall back to mTLS-only
            # even with the same trusted certificate and intact protected store.
            admin("/v3/auth/disable",{})
            auth_enabled=False
            authorized_call("writer","verify",ok=False)
            authorized_call("reader","verify",ok=False)
            assert fence_snapshot()==after
            admin("/v3/auth/enable",{})
            auth_enabled=True
            await_auth_enabled()
            authorized_call("writer","verify")
            assert privileged_snapshot()==after
            print("ADC_DEPLOYMENT_SCOPED_SERVER_RBAC_AND_PERSISTENT_FENCE_PASS",flush=True)
            # Genuine permanent controller and peer identities, independently
            # signed disposable operation intent and protected writer opening.
            # This tests the signed operation protocol, not a native config
            # publication or an actual traffic activation.
            result=subprocess.run(["sudo","--preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,DOTNET_ROOT,PATH",
                "dotnet",str(protected_fixture),"--ci-signed-operation-admission"],capture_output=True,text=True,timeout=150)
            assert result.returncode==0,"signed operation admission fixture refused"
            evidence=[line.split() for line in result.stdout.splitlines() if line.startswith("ADC_SIGNED_OPERATION_FENCE ")]
            assert len(evidence)==1 and len(evidence[0])==3
            _,signed_tx,signed_epoch=evidence[0]
            observed=admin("/v3/kv/range",{"key":b64(namespace),"serializable":False}).get("kvs",[])
            assert len(observed)==1 and observed[0]["key"]==b64(namespace)
            assert observed[0]["value"]==b64(signed_tx) and int(observed[0]["mod_revision"])==int(signed_epoch)
            assert [r for r in privileged_snapshot() if r["key"]!=b64(namespace)]==after
            print("ADC_SIGNED_OPERATION_REAL_RAFT_FENCE_AND_REPLAY_REFUSAL_PASS",flush=True)
            sys.exit(0)
        if os.environ.get("GC_ADC_NATIVE_ONLY")=="true":
            # New dedicated hosted job: reuse exactly the real three-member
            # pinned mTLS cluster, but dispatch actual licensed services and
            # shipping operator rather than synthetic terminal evidence.
            env=dict(os.environ,GC_ADC_QUORUM_CONFIG=str(writer))
            # Exercise a real separately licensed controller against the same
            # mTLS cluster, not the ordinary local-authority fixture.
            fence_key=base64.b64encode(("/gatewaycore/commercial-fleet/v1/"+scope).encode()).decode()
            def fence_snapshot():
                result=post(("127.0.0.1",ports[0]),("/v3/kv/range",{"key":fence_key,"serializable":False}),ca,writer_cert,writer_key)
                return result.get("kvs",[])
            before=fence_snapshot()
            subprocess.run(["sudo","--preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,CI,DOTNET_ROOT,PATH,GC_ADC_COMMERCIAL_ROOT,GC_ADC_QUORUM_CONFIG",
                sys.executable,str(ROOT/"tests/AdcNative/commercial_controller.py")],env=env,check=True,timeout=600)
            assert fence_snapshot()==before,"read-only commissioning changed the fleet fence"
            # A second invocation verifies the persistent identity and
            # rejects loss of an actual Raft majority without mutating state.
            verify_env=dict(env,GC_ADC_CONTROLLER_VERIFY_ONLY="true")
            paused=[]
            try:
                for container in containers[-2:]:
                    docker("pause",container);paused.append(container)
                subprocess.run(["sudo","--preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,CI,DOTNET_ROOT,PATH,GC_ADC_COMMERCIAL_ROOT,GC_ADC_QUORUM_CONFIG,GC_ADC_CONTROLLER_VERIFY_ONLY",
                    sys.executable,str(ROOT/"tests/AdcNative/commercial_controller.py")],env=verify_env,check=True,timeout=45)
            finally:
                for container in reversed(paused):docker("unpause",container)
            deadline=time.monotonic()+30
            while True:
                try:
                    assert fence_snapshot()==before
                    break
                except Exception:
                    if time.monotonic()>=deadline:raise
                    time.sleep(1)
            print("ADC_COMMISSIONED_CONTROLLER_REAL_QUORUM_PASS",flush=True)
            subprocess.run(["sudo","--preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,CI,DOTNET_ROOT,PATH,GC_ADC_COMMERCIAL_ROOT,GC_ADC_QUORUM_CONFIG,GC_ADC_SEPARATE_IDENTITIES,GC_ADC_UPGRADE_TARGET_ROOT,GC_ADC_PERSISTENCE_ROTATION,GC_ADC_SPLIT_CREDENTIALS,GC_ADC_PAIRED_REFUSAL,GC_ADC_PAIRED_UPGRADE_PREVIOUS_SOURCE,GITHUB_EVENT_NAME",
                sys.executable,str(ROOT/"tests/AdcNative/dual_engine.py")],env=env,check=True,
                timeout=5400 if os.environ.get("GC_ADC_PAIRED_UPGRADE_PREVIOUS_SOURCE") else
                3600 if os.environ.get("GC_ADC_UPGRADE_TARGET_ROOT") else 1100)
            sys.exit(0)
        # Separate VIP owner namespace, exact canonical address and independent client cert.
        vip_scope=hashlib.sha256(b"gatewaycore-adc-vip-v1\nci\n192.0.2.10").hexdigest().upper()
        vip_key=base64.b64encode(("/gatewaycore/adc-vip/v1/"+vip_scope).encode()).decode()
        vip_reader=root/"vip-reader.json";vip_writer=root/"vip-writer.json";vip_successor=root/"vip-successor.json"
        for path,role in [(vip_reader,"reader"),(vip_writer,"writer"),(vip_successor,"vip-successor")]:
            cert,key,_=ids[role]
            path.write_text(json.dumps({"scope":vip_scope,"clusterId":cluster,"caFile":ca,"certFile":cert,
                                        "keyFile":key,"endpoints":endpoints}));path.chmod(0o600)
        # Independent disposable P-256 signing authority. No production keys.
        fence_key=root/"fence.key";fence_pub=root/"fence.pub";sig=root/"permit.der";message=root/"permit.txt"
        subprocess.run(["openssl","genpkey","-algorithm","EC","-pkeyopt","ec_paramgen_curve:P-256","-out",str(fence_key)],check=True)
        fence_key.chmod(0o600)
        subprocess.run(["openssl","pkey","-in",str(fence_key),"-pubout","-out",str(fence_pub)],check=True)
        spki=subprocess.check_output(["openssl","pkey","-pubin","-in",str(fence_pub),"-outform","DER"])
        authority_config=json.loads(vip_writer.read_text())
        authority_config.update(vipFencePublicKeyFile=str(fence_pub),vipFencePublicKeySha256=hashlib.sha256(spki).hexdigest().upper())
        vip_writer.write_text(json.dumps(authority_config));vip_writer.chmod(0o600)
        def permit(old,epoch,new,expires):
            message.write_text("\n".join(("GatewayCore.VIP.HardFence.v1",vip_scope,old,str(epoch),new,str(expires))),encoding="utf-8")
            subprocess.run(["openssl","dgst","-sha256","-sign",str(fence_key),"-out",str(sig),str(message)],check=True)
        def owner(*args,ok=True):
            return json.loads(run("--vip-owner",vip_writer,vip_scope,*args,ok=ok)) if ok else run("--vip-owner",vip_writer,vip_scope,*args,ok=False)
        reader_pin=ids["reader"][2];successor_pin=ids["vip-successor"][2]
        run("vip-check",vip_reader,vip_scope,1,ok=False)
        expires=int(time.time())+120
        permit("-",0,reader_pin,expires)
        vip_epoch=owner("activate","-",0,reader_pin,expires,sig)["epoch"]
        run("vip-check",vip_reader,vip_scope,vip_epoch)
        run("vip-check",vip_successor,vip_scope,vip_epoch,ok=False)
        run("vip-check",vip_reader,vip_scope,vip_epoch+1,ok=False)
        run("vip-check",vip_reader,scope,vip_epoch,ok=False)
        owner("activate","-",0,reader_pin,expires,sig,ok=False)
        owner("revoke",reader_pin,vip_epoch+1,ok=False)
        revoked=owner("revoke",reader_pin,vip_epoch)["epoch"]
        assert revoked>vip_epoch
        run("vip-check",vip_reader,vip_scope,vip_epoch,ok=False)
        run("vip-check",vip_successor,vip_scope,revoked,ok=False)
        # Replay and wrong-successor permits cannot authorize the new owner.
        owner("activate","-",0,reader_pin,expires,sig,ok=False)
        expires=int(time.time())+120
        permit(reader_pin,revoked,successor_pin,expires)
        owner("activate",reader_pin,revoked,reader_pin,expires,sig,ok=False)
        vip_epoch=owner("activate",reader_pin,revoked,successor_pin,expires,sig)["epoch"]
        assert vip_epoch>revoked
        run("vip-check",vip_successor,vip_scope,vip_epoch)
        run("vip-check",vip_reader,vip_scope,vip_epoch,ok=False)
        owner("activate",reader_pin,revoked,successor_pin,expires,sig,ok=False)
        assert owner("status")=={"owner":"vip_"+successor_pin,"epoch":vip_epoch}
        print("PASS: actual Raft VIP revoke, signed exact successor CAS, replay and old owner rejection",flush=True)
        # The real interrupted-transaction fixture reserves A*24. Never reuse a completed ID.
        one="rollout_"+"6"*24;two="rollout_"+"7"*24
        def contender(tx):
            p=subprocess.run(["dotnet",str(fixture),"acquire",str(writer),tx,"0"],capture_output=True,text=True,timeout=30)
            return tx,p
        with ThreadPoolExecutor(max_workers=2) as executor:
            race=list(executor.map(contender,(one,two)))
        winners=[(tx,int(p.stdout)) for tx,p in race if p.returncode==0]
        assert len(winners)==1,[(tx,p.returncode,p.stderr) for tx,p in race]
        tx,epoch=winners[0];loser=two if tx==one else one
        run("assert",reader,tx,epoch)
        run("assert",reader,loser,epoch,ok=False)
        run("release",writer,loser,epoch,ok=False)
        run("acquire",writer,loser,epoch,ok=False)
        run("release",writer,tx,epoch)
        run("acquire",writer,tx,epoch,ok=False)
        next_epoch=int(run("acquire",writer,loser,epoch))
        assert next_epoch>epoch
        run("assert",reader,tx,epoch,ok=False)
        run("release",writer,tx,epoch)
        run("wrong-outcome",writer,tx,epoch,ok=False)
        run("assert",reader,loser,next_epoch)
        run("release",writer,loser,next_epoch)
        print("PASS: actual independent controller CAS race, exact owner release, monotonic epoch and stale rejection",flush=True)
        # Exercise the actual ADC durable fence lifecycle against the same
        # live pinned mTLS Raft cluster, with independent process restarts.
        adc_dll=Path(os.environ["GC_ADC_FENCE_DLL"])
        assert adc_dll.is_file()
        adc_dir=root/"adc-fence"
        def adc(op,ok=True):
            result=subprocess.run(["dotnet",str(adc_dll),"--disposable-real-adc-fence",op,str(writer),str(adc_dir)],
                text=True,capture_output=True,timeout=35)
            if (result.returncode==0)!=ok:
                raise AssertionError(op+": "+result.stdout+result.stderr)
            if ok and op!="init":assert "ADC_REAL_FENCE_"+op.upper()+"_PASS" in result.stdout
        adc("init")
        adc("acquire")
        adc("assert")
        adc("pending",ok=False)
        adc_tx="rollout_112233445566778899AABBCC"
        receipt=json.loads((adc_dir/("adc-fence-"+adc_tx+".json")).read_text())
        adc_epoch=receipt["epoch"]
        assert adc_epoch>next_epoch and not receipt["released"]
        run("assert",reader,adc_tx,adc_epoch)
        competitor="rollout_"+"9"*24
        run("acquire",writer,competitor,adc_epoch,ok=False)
        paused=[]
        try:
            docker("pause",containers[-1]);paused.append(containers[-1])
            # The paused member may be leader. Allow only bounded read-only
            # convergence on the two surviving members; no mutation retry.
            deadline=time.monotonic()+30
            while True:
                try:
                    adc("assert")
                    break
                except AssertionError as exc:
                    if "No consistent authenticated Raft majority." not in str(exc) or time.monotonic()>=deadline:
                        raise
                    time.sleep(1)
            docker("pause",containers[-2]);paused.append(containers[-2])
            adc("assert",ok=False)
            adc("release",ok=False)
            assert not json.loads((adc_dir/("adc-fence-"+adc_tx+".json")).read_text())["released"]
        finally:
            for c in reversed(paused):docker("unpause",c)
        # Wait only for the restored Raft majority; no repeat of mutation.
        deadline=time.monotonic()+30
        while True:
            try:
                adc("assert")
                break
            except AssertionError:
                if time.monotonic()>=deadline:raise
                time.sleep(1)
        adc("release")
        adc("release")
        adc("acquire",ok=False)
        assert json.loads((adc_dir/("adc-fence-"+adc_tx+".json")).read_text())["released"]
        next_adc_epoch=int(run("acquire",writer,competitor,adc_epoch))
        assert next_adc_epoch>adc_epoch
        adc("release")
        run("assert",reader,competitor,next_adc_epoch)
        run("release",writer,competitor,next_adc_epoch)
        print("ADC_REAL_PERSISTENT_FENCE_PARTITION_RECOVERY_PASS",flush=True)
        # Initial activation uses a separate transaction and the actual Raft
        # transport. Host marker mutations are synthetic, not native services.
        initial_dir=root/"adc-initial-live-interrupted"
        initial_tx="rollout_314159265358979323846264"
        def initial(op,directory,expected=None):
            result=subprocess.run(["dotnet",str(adc_dll),"--disposable-real-adc-activation",op,str(writer),str(directory)],
                text=True,capture_output=True,timeout=45)
            if expected is None:
                if result.returncode==0:raise AssertionError("Activation unexpectedly succeeded without quorum")
            elif result.returncode!=expected:
                raise AssertionError(op+": "+result.stdout+result.stderr)
            return result.stdout
        initial("init",initial_dir,0)
        initial("interrupt",initial_dir,79)
        initial_receipt=initial_dir/("adc-initial-activation-"+initial_tx+".json")
        pending_bytes=initial_receipt.read_bytes()
        pending=json.loads(pending_bytes)
        assert pending["epoch"]>next_adc_epoch and pending["outcome"] is None and not pending["released"]
        assert (initial_dir/"l4.running").is_file() and not (initial_dir/"gateway.running").exists()
        run("assert",reader,initial_tx,pending["epoch"])
        paused=[]
        try:
            for member in containers[-2:]:
                docker("pause",member);paused.append(member)
            initial("recover",initial_dir)
            assert initial_receipt.read_bytes()==pending_bytes
            assert (initial_dir/"l4.running").is_file() and not (initial_dir/"gateway.running").exists()
        finally:
            for member in reversed(paused):docker("unpause",member)
        deadline=time.monotonic()+30
        while True:
            try:
                run("assert",reader,initial_tx,pending["epoch"])
                break
            except Exception:
                if time.monotonic()>=deadline:raise
                time.sleep(1)
        assert "ADC_INITIAL_ACTIVATION_ROLLED_BACK" in initial("recover",initial_dir,78)
        terminal=json.loads(initial_receipt.read_bytes())
        assert terminal["epoch"]==pending["epoch"] and terminal["outcome"]=="rolled-back" and terminal["released"]
        assert not (initial_dir/"l4.running").exists() and not (initial_dir/"gateway.running").exists()
        assert "ADC_INITIAL_ACTIVATION_ROLLED_BACK" in initial("recover",initial_dir,78)
        committed_dir=root/"adc-initial-live-success"
        initial("init",committed_dir,0)
        assert "ADC_INITIAL_ACTIVATION_COMMITTED" in initial("success",committed_dir,0)
        committed=json.loads((committed_dir/"adc-initial-activation-rollout_271828182845904523536028.json").read_bytes())
        assert committed["epoch"]>terminal["epoch"] and committed["outcome"]=="activated" and committed["released"]
        assert (committed_dir/"gateway.running").is_file() and (committed_dir/"l4.running").is_file()
        assert "ADC_INITIAL_ACTIVATION_COMMITTED" in initial("recover",committed_dir,0)
        print("ADC_REAL_INITIAL_ACTIVATION_FENCE_INTERRUPTION_RECOVERY_PASS",flush=True)
        # Real product acceptance uses the same three-member quorum, not mocks.
        env=dict(os.environ,GATEWAYCORE_FLEET_QUORUM_CONFIG=str(writer),GATEWAYCORE_AGENT_QUORUM_CONFIG=str(reader),
                 GC_FLEET_QUORUM_MEMBER_CONTAINERS=json.dumps(containers))
        subprocess.run([sys.executable,str(ROOT/"control-center/tests/EngineConfigSecurityTests/agent_crl_acceptance.py")],
            env=env,check=True,timeout=700)
        # Repeat quorum proof under actual 1/3 and 2/3 failures.
        one="rollout_"+"C"*24;two="rollout_"+"D"*24
        epoch=int(run("acquire",writer,one,0))
        docker("stop","--time","1",containers[-1])
        run("vip-check",vip_successor,vip_scope,vip_epoch)
        run("assert",reader,one,epoch)
        run("acquire",writer,two,epoch,ok=False)
        docker("stop","--time","1",containers[-2])
        run("vip-check",vip_successor,vip_scope,vip_epoch,ok=False)
        owner("status",ok=False)
        run("assert",reader,one,epoch,ok=False)
        run("release",writer,one,epoch,ok=False)
        print("COMMERCIAL_FLEET_RAFT_FENCE_ACCEPTANCE_PASS",flush=True)
    finally:
        for c in reversed(containers):
            try:docker("rm","-f",c,timeout=15)
            except Exception:pass
        try:docker("network","rm",network,timeout=15)
        except Exception:pass
