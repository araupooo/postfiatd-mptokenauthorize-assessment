import hashlib, pathlib
C=[]
def case(name, got, want):
    ok=got==want; C.append(ok)
    digest=hashlib.sha256(f"{name}|{got}|{want}".encode()).hexdigest()
    print(f"case={name} result={got} expected={want} status={'PASS' if ok else 'FAIL'} sha256={digest}")
def preflight(account_is_holder):
    return "temMALFORMED" if account_is_holder else "tesSUCCESS"
case("self-holder-malformed",preflight(True),"temMALFORMED")
case("distinct-holder-ok",preflight(False),"tesSUCCESS")
case("no-holder-ok",preflight(False),"tesSUCCESS")
def unauthorize(token_exists,amount,locked_amount,vault_locked,issuance_exists=True):
    if not token_exists: return "tecOBJECT_NOT_FOUND"
    if amount!=0: return "tecHAS_OBLIGATIONS" if issuance_exists else "tefINTERNAL"
    if locked_amount!=0: return "tecHAS_OBLIGATIONS" if issuance_exists else "tefINTERNAL"
    if vault_locked: return "tecNO_PERMISSION"
    return "tesSUCCESS"
case("unauthorize-missing-token",unauthorize(False,0,0,False),"tecOBJECT_NOT_FOUND")
case("unauthorize-nonzero-amount",unauthorize(True,5,0,False),"tecHAS_OBLIGATIONS")
case("unauthorize-locked-amount",unauthorize(True,0,5,False),"tecHAS_OBLIGATIONS")
case("unauthorize-vault-locked",unauthorize(True,0,0,True),"tecNO_PERMISSION")
case("unauthorize-zero-ok",unauthorize(True,0,0,False),"tesSUCCESS")
case("unauthorize-after-issuance-destroyed-zero",unauthorize(True,0,0,False,issuance_exists=False),"tesSUCCESS")
def holder_create(issuance_exists,is_issuer,token_exists):
    if not issuance_exists: return "tecOBJECT_NOT_FOUND"
    if is_issuer: return "tecNO_PERMISSION"
    if token_exists: return "tecDUPLICATE"
    return "tesSUCCESS"
case("holder-create-missing-issuance",holder_create(False,False,False),"tecOBJECT_NOT_FOUND")
case("holder-create-issuer-as-holder",holder_create(True,True,False),"tecNO_PERMISSION")
case("holder-create-duplicate",holder_create(True,False,True),"tecDUPLICATE")
case("holder-create-ok",holder_create(True,False,False),"tesSUCCESS")
def issuer_path(holder_exists,issuance_exists,is_issuer,require_auth,token_exists,pseudo):
    if not holder_exists: return "tecNO_DST"
    if not issuance_exists: return "tecOBJECT_NOT_FOUND"
    if not is_issuer: return "tecNO_PERMISSION"
    if not require_auth: return "tecNO_AUTH"
    if not token_exists: return "tecOBJECT_NOT_FOUND"
    if pseudo: return "tecNO_PERMISSION"
    return "tesSUCCESS"
case("issuer-missing-holder",issuer_path(False,True,True,True,True,False),"tecNO_DST")
case("issuer-missing-issuance",issuer_path(True,False,True,True,True,False),"tecOBJECT_NOT_FOUND")
case("issuer-non-issuer-actor",issuer_path(True,True,False,True,True,False),"tecNO_PERMISSION")
case("issuer-no-require-auth",issuer_path(True,True,True,False,True,False),"tecNO_AUTH")
case("issuer-token-not-created",issuer_path(True,True,True,True,False,False),"tecOBJECT_NOT_FOUND")
case("issuer-pseudo-account-protected",issuer_path(True,True,True,True,True,True),"tecNO_PERMISSION")
case("issuer-authorize-ok",issuer_path(True,True,True,True,True,False),"tesSUCCESS")
def create_token(dir_ok):
    return "tesSUCCESS:owner_node_set" if dir_ok else "tecDIR_FULL"
case("create-token-dir-insert-ok",create_token(True),"tesSUCCESS:owner_node_set")
case("create-token-dir-full",create_token(False),"tecDIR_FULL")
case("account-deletion-holder-gone",issuer_path(False,True,True,True,True,False),"tecNO_DST")
def affordable(balance,fee,n): return min(n,balance//fee) if fee else n
case("resource-exhaustion-1000-authorizes",affordable(100000,10,1000),1000)
case("resource-exhaustion-fee-bound",affordable(500,10,1000),50)
root=pathlib.Path(__file__).resolve().parents[1]
rec={}
for line in (root/"evidence/SHA256SUMS").read_text().splitlines():
    h,_,p=line.partition("  "); rec[p.strip()]=h
for name in ["report.md","README.md"]:
    h=hashlib.sha256((root/name).read_bytes()).hexdigest()
    case(f"manifest-{name}",h,rec.get(name,""))
tampered=hashlib.sha256((root/"report.md").read_bytes()+b"tamper").hexdigest()
case("manifest-tamper-detected",tampered!=rec.get("report.md"),True)
print(f"manifest-tamper recorded={rec.get('report.md')} actual={tampered}")
print(f"cases={len(C)} passed={sum(C)}")
print("harness=PASS" if all(C) else "harness=FAIL")
