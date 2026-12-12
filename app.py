"""Local PII Shield — privacy-first synthetic resume screening research prototype."""
import sys, json, io, zipfile
from pathlib import Path
from datetime import datetime, timedelta, timezone

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT / "src"))

import streamlit as st
import pandas as pd

from pii_shield.extract import extract_text, validate_extracted_text
from pii_shield.detector import analyze_text
from pii_shield.redaction import redact_text
from pii_shield.gateway import privacy_gate, release_allowed
from pii_shield.security import inspect_untrusted_resume
from pii_shield.audit import write_audit, write_failure_audit, write_access_event, ACCESS_LOG_PATH
from pii_shield.auth import (ROLES, MIN_PASSWORD_LENGTH, SESSION_IDLE_MINUTES, allowed_pages, can, create_user,
                             list_users, reset_password, session_expired, set_active, users_exist, verify)
from pii_shield.llm import analyze_with_ollama, DEFAULT_MODEL, ollama_status
from pii_shield.evaluate import evaluate
from pii_shield.export import make_export, protected_filename

st.set_page_config(page_title="Local PII Shield", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")
st.markdown("""
<style>
.block-container{max-width:1500px;padding-top:1.2rem;padding-bottom:3rem}
.hero{padding:1.8rem 2rem;border-radius:22px;background:linear-gradient(115deg,#10243e,#155b78 58%,#159b91);color:#fff;margin-bottom:1.2rem;box-shadow:0 12px 32px #10243e22}
.hero h1{color:white;font-size:2.15rem;margin:0}.hero p{color:#e3f5f7;margin:.4rem 0 0}
.eyebrow{letter-spacing:.13em;text-transform:uppercase;font-size:.72rem;font-weight:800;color:#7ddbd0}
.step{border:1px solid rgba(120,150,170,.28);border-radius:16px;padding:1rem 1.1rem;min-height:125px;background:linear-gradient(145deg,rgba(100,160,180,.09),rgba(100,160,180,.025))}
.step .num{font-size:.78rem;font-weight:800;color:#20a69b}.step b{font-size:1.05rem}
.panel{border:1px solid rgba(120,150,170,.25);border-radius:16px;padding:1rem 1.2rem;background:rgba(100,150,170,.045)}
.pill{display:inline-block;border-radius:20px;padding:.25rem .65rem;margin:.12rem;background:rgba(32,166,155,.13);font-size:.8rem}
[data-testid="stMetric"]{border:1px solid rgba(120,150,170,.25);padding:13px;border-radius:14px;background:rgba(100,150,170,.04)}
div.stButton>button,div.stDownloadButton>button{border-radius:11px;font-weight:650;min-height:2.65rem}
[data-testid="stSidebar"]{border-right:1px solid rgba(120,150,170,.2)}
.small-note{font-size:.86rem;opacity:.78}
</style>
<div class="hero"><div class="eyebrow">Privacy-first recruitment research prototype</div><h1>🛡️ Local PII Shield</h1><p>Detect locally · redact intelligently · validate twice · analyze privately · keep humans in control</p></div>
""", unsafe_allow_html=True)

# ----------------------------- helpers -------------------------------------
def process_file(upload):
    stage="text_extraction"
    try:
        raw=validate_extracted_text(extract_text(upload.name,upload.getvalue()))
        stage="pii_detection"
        findings=analyze_text(raw,custom=True)
        flags=inspect_untrusted_resume(raw)
        stage="redaction"
        safe=redact_text(raw,findings)
        stage="second_pass_validation"
        gate=privacy_gate(safe)
        document_id=write_audit(upload.name,findings,gate,len(flags))
        return {"document_id":document_id,"name":upload.name,"source_type":Path(upload.name).suffix.lower(),"original":raw,
                "sanitized":safe,"findings":findings,"gate":gate,"flags":flags,
                "types":sorted({f.entity_type for f in findings}),"count":len(findings)}
    except Exception as exc:
        write_failure_audit(upload.name,stage,type(exc).__name__)
        raise


REVEAL_SECONDS=120
ACCESS_REASONS=["Check redaction quality","Candidate correction or access request","Privacy incident investigation","Audit or compliance review"]


def current_user():
    return st.session_state.get("auth_user"), st.session_state.get("auth_role")


def render_original(r,selected):
    """Original text is shown only to a Privacy Officer, after password re-entry and a recorded reason."""
    user,role=current_user()
    if not can(role,"reveal_original"):
        st.info("🔒 Restricted. Only the Privacy Officer role can view original resume content. Recruiters work from the sanitized version, so names and contact details never reach the screening step.")
        return
    reveal=st.session_state.get("reveal")
    now=datetime.now(timezone.utc)
    if reveal and reveal["document_id"]==r["document_id"] and reveal["until"]>now:
        left=int((reveal["until"]-now).total_seconds())
        st.warning(f"Original text visible for about {left} more seconds. This access is recorded in the access log (reason: {reveal['reason']}). Do not screenshot or copy original values.")
        st.text_area("Original text",r["original"],height=280,key=f"orig_{r['document_id']}")
        if st.button("🙈 Hide original now",key=f"hide_{r['document_id']}"):
            st.session_state.pop("reveal",None); st.rerun()
        return
    if reveal: st.session_state.pop("reveal",None)
    st.caption("Viewing the original requires a reason and your password. Each view is logged with your username, the document ID and the reason — never the resume content.")
    with st.form(f"reveal_form_{r['document_id']}",clear_on_submit=True):
        reason=st.selectbox("Reason for access",ACCESS_REASONS)
        password=st.text_input("Re-enter your password",type="password")
        submitted=st.form_submit_button("🔓 Reveal original for 2 minutes")
    if submitted:
        ok,_,message=verify(user,password)
        if ok:
            st.session_state["reveal"]={"document_id":r["document_id"],"reason":reason,"until":now+timedelta(seconds=REVEAL_SECONDS)}
            write_access_event("ORIGINAL_VIEWED",user,role,document_id=r["document_id"],reason=reason)
            st.rerun()
        else:
            write_access_event("ORIGINAL_VIEW_DENIED",user,role,document_id=r["document_id"],reason=reason)
            st.error(message)


def render_workflow():
    st.markdown("### ✨ Resume protection workspace")
    st.caption("Process synthetic resumes locally. Original documents are never uploaded to a hosted AI service.")
    cols=st.columns(4)
    steps=[("01 · INGEST","📄 Upload","TXT, selectable PDF, DOCX"),("02 · DETECT","🔎 Identify PII","Presidio + spaCy + Canadian rules"),("03 · PROTECT","🧽 Redact & validate","Typed placeholders + second scan"),("04 · REVIEW","🤖 Local analysis","Only validated text can reach Ollama")]
    for col,(num,title,desc) in zip(cols,steps):
        with col: st.markdown(f'<div class="step"><div class="num">{num}</div><b>{title}</b><p class="small-note">{desc}</p></div>',unsafe_allow_html=True)
    st.write("")
    left,right=st.columns([1.2,1])
    with left:
        uploads=st.file_uploader("📂 Select resume files",type=["pdf","docx","txt"],accept_multiple_files=True,
            help="Selectable-text PDF only; scanned/image-only PDFs are not OCR processed. Maximum 10 MB per file.")
        st.caption("Maximum 10 MB per document · 200,000 extracted characters")
    with right:
        job=st.text_area("🎯 Optional job description",placeholder="Paste job-related requirements. This text is also scanned and sanitized before Ollama.",height=120)
        export_fmt=st.selectbox("Protected resume export format",["PDF","DOCX","TXT"])
    if st.button("🔐 Scan & protect selected resumes",type="primary",disabled=not uploads,width="stretch"):
        results=[]; errors=[]; bar=st.progress(0,text="Starting local privacy pipeline…")
        for i,up in enumerate(uploads):
            try: results.append(process_file(up))
            except Exception as exc: errors.append({"File":up.name,"Stage":"Processing","Error":f"{type(exc).__name__}: {exc}"})
            bar.progress((i+1)/len(uploads),text=f"Processed {i+1} of {len(uploads)}")
        st.session_state["workspace_results"]=results
        st.session_state["workspace_errors"]=errors
        st.session_state.pop("workspace_llm",None)
        bar.empty(); st.rerun()

    results=st.session_state.get("workspace_results",[]); errors=st.session_state.get("workspace_errors",[])
    if errors:
        st.error("⚠️ One or more documents could not complete processing. Failed documents are blocked from AI analysis.")
        st.dataframe(pd.DataFrame(errors),width="stretch",hide_index=True)
    if not results: return
    passed=sum(bool(x["gate"].get("passed")) for x in results)
    m=st.columns(4); m[0].metric("📄 Processed",len(results)); m[1].metric("🟢 Gate passed",passed); m[2].metric("🔎 PII findings",sum(x["count"] for x in results)); m[3].metric("⛔ Blocked",len(results)-passed)
    st.markdown("#### Processing overview")
    summary=[{"Resume":r["name"],"Format":r["source_type"].upper().lstrip("."),"Findings":r["count"],"PII categories":", ".join(r["types"]) or "None detected","Gateway":"PASS" if r["gate"].get("passed") else "BLOCK"} for r in results]
    st.dataframe(pd.DataFrame(summary),width="stretch",hide_index=True)
    labels=[f"{r['name']} · {'🟢 PASS' if r['gate'].get('passed') else '⛔ BLOCK'}" for r in results]
    selected=st.selectbox("Select a document to inspect",range(len(results)),format_func=lambda i:labels[i])
    r=results[selected]
    if r["gate"].get("passed"):
        st.success("🟢 SECOND-PASS GATE: PASS — no configured detectable PII remains. This is risk reduction, not proof of anonymity.")
    else:
        st.error("⛔ SECOND-PASS GATE: BLOCK — this resume cannot be sent to Ollama.")
        st.json(r["gate"])
    if r["flags"]:
        kinds=", ".join(sorted({f["pattern"] for f in r["flags"]}))
        st.warning(f"🧩 {len(r['flags'])} instruction-like pattern(s) detected in untrusted resume content ({kinds}). The text is treated as data and the model is instructed to ignore embedded instructions.")
    tabs=st.tabs(["🛡️ Sanitized resume","🔎 PII findings","📄 Original (local only)"])
    with tabs[0]:
        st.text_area("Protected text",r["sanitized"],height=300,key=f"safe_{r['document_id']}")
        if release_allowed(r["gate"],r["sanitized"]):
            data,mime,ext=make_export(r["sanitized"],export_fmt)
            st.download_button(f"⬇️ Download protected {export_fmt}",data,protected_filename(selected + 1, ext),mime,width="stretch")
        else:
            st.error("Download disabled: this document did not pass the second-pass privacy gateway.")
    with tabs[1]:
        if r["findings"]:
            rows=[{"PII category":f.entity_type,"Confidence":round(float(f.score),2),"Text span":f"{f.start}–{f.end}","Replacement":f"[REDACTED_{f.entity_type}]"} for f in r["findings"]]
            st.dataframe(pd.DataFrame(rows),width="stretch",hide_index=True)
        else: st.info("No configured PII patterns were detected. This does not establish that the document is anonymous.")
        for typ in r["types"]: st.markdown(f'<span class="pill">{typ}</span>',unsafe_allow_html=True)
    with tabs[2]:
        render_original(r,selected)

    st.markdown("#### 🤖 Local Ollama analysis")
    st.caption("The selected resume and job description are independently scanned and sanitized. The local model must not rank candidates or make hiring decisions.")
    if not release_allowed(r["gate"],r["sanitized"]):
        st.session_state.pop("workspace_llm",None)
        st.info("AI analysis is disabled because this selected resume did not pass the privacy gateway.")
    elif not job.strip(): st.info("Add a job description above to enable a job-related summary.")
    elif st.button("🚀 Analyze this selected resume with Ollama",type="primary",width="stretch"):
        try:
            jf=analyze_text(job,custom=True); safe_job=redact_text(job,jf); jgate=privacy_gate(safe_job)
            if not jgate.get("passed"): raise RuntimeError("Job description failed second-pass privacy validation; analysis blocked.")
            with st.spinner("Running local model…"):
                answer=analyze_with_ollama(r["sanitized"],safe_job,model=model)
            st.session_state["workspace_llm"]={"resume":r["name"],"result":answer}
        except Exception as exc: st.error(f"Local AI step stopped safely: {type(exc).__name__}: {exc}")
    llm=st.session_state.get("workspace_llm")
    if release_allowed(r["gate"],r["sanitized"]) and llm and llm.get("resume")==r["name"]:
        st.success("Local analysis completed. Human review is required; no hiring decision was made.")
        st.json(llm["result"])
    st.markdown("#### 📦 Batch export")
    releasable=[item for item in results if release_allowed(item.get("gate",{}),item.get("sanitized",""))]
    blocked_count=len(results)-len(releasable)
    if releasable:
        z=io.BytesIO()
        with zipfile.ZipFile(z,"w",zipfile.ZIP_DEFLATED) as archive:
            for item in releasable:
                payload,_,ext=make_export(item["sanitized"],export_fmt)
                archive.writestr(protected_filename(results.index(item) + 1, ext),payload)
        st.download_button(f"📦 Download {len(releasable)} gateway-approved protected resume(s)",z.getvalue(),f"protected_resumes_{datetime.now():%Y%m%d_%H%M}.zip","application/zip",width="stretch")
    if blocked_count:
        st.warning(f"{blocked_count} blocked resume(s) are excluded from downloads and Ollama analysis.")


def render_synthetic_studio():
    st.markdown("### 🧪 Synthetic resume studio")
    st.caption("Generate 30 fictional candidate profiles. Each resume is saved in one randomly selected format: TXT, DOCX or PDF.")
    st.markdown('<div class="panel"><b>Research-safe sample data</b><br>These generated profiles are fictional. The separate labelled corpus supports repeatable A/B/C measurement.</div>',unsafe_allow_html=True)
    from pii_shield.synthetic import generate_demo_resumes, generate_corpus
    corpus_size=st.slider("Labelled evaluation corpus size",min_value=20,max_value=50,value=30,step=5)
    a,b,c=st.columns([1,1,2])
    with a:
        if st.button("✨ Generate / refresh 30 profiles",type="primary",width="stretch"):
            st.session_state["demo_resumes"]=generate_demo_resumes(count=30, output_dir="data/synthetic")
            st.success("30 fictional resumes generated in data/synthetic, with a randomly selected format for each profile.")
    with b:
        if st.button("🏷️ Generate labelled corpus",width="stretch"):
            records=generate_corpus(count=corpus_size); st.success(f"Generated {len(records)} labelled TXT evaluation records.")
    with c: st.caption("Synthetic data only · no real candidate information")
    demo=st.session_state.get("demo_resumes",[])
    if not demo:
        st.info("Select Generate / refresh 30 profiles to create your sample library.")
        return
    format_counts={fmt:sum(1 for item in demo if fmt in item["files"]) for fmt in ["TXT","DOCX","PDF"]}
    m=st.columns(4); m[0].metric("Unique candidates",len(demo)); m[1].metric("Files",sum(len(x["files"]) for x in demo)); m[2].metric("TXT / DOCX / PDF",f"{format_counts['TXT']} / {format_counts['DOCX']} / {format_counts['PDF']}"); m[3].metric("Saved in","data/synthetic/")
    bundle=io.BytesIO()
    with zipfile.ZipFile(bundle,"w",zipfile.ZIP_DEFLATED) as archive:
        for item in demo:
            fmt=next(iter(item["files"]))
            archive.write(item["files"][fmt],arcname=f"{item['label'].replace(' ','_')}/{item['filenames'][fmt]}")
    st.download_button("📦 Download all 30 synthetic resumes",bundle.getvalue(),"Local_PII_Shield_30_Synthetic_Resumes_Random_Formats.zip","application/zip",type="primary",width="stretch")
    q=st.text_input("🔍 Search candidates by number, role, skill or name",placeholder="e.g. Resume 12, Cloud Security, Python")
    filtered=[x for x in demo if q.casefold() in f"{x['label']} {x['name']} {x['role']} {x['summary']} {' '.join(x['skills'])}".casefold()] if q.strip() else demo
    st.caption(f"Showing {len(filtered)} of {len(demo)} fictional profiles")
    for start in range(0,len(filtered),3):
        cols=st.columns(3)
        for col,item in zip(cols,filtered[start:start+3]):
            with col:
                st.markdown(f'<div class="step"><div class="eyebrow">{item["label"]} · FICTIONAL</div><b>{item["role"]}</b><p>{item["name"]}</p><p class="small-note">{item["summary"]}</p><p class="small-note">🎓 {item["education"]}</p></div>',unsafe_allow_html=True)
                st.caption("🧰 "+" · ".join(item["skills"]))
                fmt=next(iter(item["files"]))
                st.caption(f"📄 Generated file format: {fmt}")
                with st.expander(f"Preview {item['label']}"): st.text(item["text"])
    st.caption("Generated resume files are stored locally in data/synthetic/. The evaluation labels.json and synthetic_resume_*.txt corpus are retained separately in the same folder.")


def render_evaluation():
    st.markdown("### 📊 A/B/C evaluation lab")
    st.caption("Run the proposal's three configurations against the labelled synthetic corpus.")
    st.markdown("<div class='panel'><b>A · No filtering</b> — synthetic baseline only<br><b>B · Presidio default</b> — default recognizers, single-pass redaction<br><b>C · Enhanced gateway</b> — custom Canadian recognizers, second-pass validation and fail-closed blocking</div>",unsafe_allow_html=True)
    corpus=Path("data/synthetic/labels.json")
    if not corpus.exists():
        st.warning("No labelled corpus found yet. Generate it in Synthetic resume studio or use the button below.")
        if st.button("Generate 30 labelled synthetic resumes",type="primary"):
            from pii_shield.synthetic import generate_corpus
            generate_corpus(count=30); st.rerun()
        return
    try: count=len(json.loads(corpus.read_text(encoding="utf-8")))
    except Exception: count=0
    st.metric("Labelled evaluation resumes",count)
    if st.button("▶ Run A/B/C evaluation",type="primary",width="stretch"):
        try:
            with st.spinner("Running detector configurations and calculating metrics…"):
                rows=evaluate()
            st.session_state["evaluation_rows"]=rows
            st.success("Evaluation completed. Review the metrics and their limitations below.")
        except Exception as exc: st.error(f"Evaluation could not complete: {type(exc).__name__}: {exc}")
    rows=st.session_state.get("evaluation_rows")
    if rows:
        df=pd.DataFrame(rows)
        st.dataframe(df.astype(str),width="stretch",hide_index=True)
        metric=st.selectbox("Visualize metric",["precision","recall","f1","residual_labelled_pii_rate","utility_retention","mean_latency_ms"])
        chart_df=pd.DataFrame({"configuration":df["configuration"].str.split("_").str[0],
                               "value":pd.to_numeric(df[metric],errors="coerce")})
        missing=chart_df[chart_df["value"].isna()]["configuration"].tolist()
        import altair as alt
        y_scale=alt.Scale(domain=[0,1]) if metric!="mean_latency_ms" else alt.Scale(zero=True)
        chart=(alt.Chart(chart_df.dropna()).mark_bar(cornerRadiusTopLeft=4,cornerRadiusTopRight=4,size=60)
               .encode(x=alt.X("configuration:N",title="Configuration",sort=["A","B","C"],axis=alt.Axis(labelAngle=0)),
                       y=alt.Y("value:Q",title=metric,scale=y_scale),
                       tooltip=["configuration","value"]).properties(height=320))
        st.altair_chart(chart,width="stretch")
        if missing: st.caption(f"{', '.join(missing)}: {metric} is N/A (no PII predicted, so it cannot be calculated).")
        report=Path("reports/evaluation.csv")
        by_type=Path("reports/evaluation_by_pii_type.csv")
        if report.exists(): st.download_button("⬇️ Download overall evaluation CSV",report.read_bytes(),"local_pii_shield_evaluation.csv","text/csv")
        if by_type.exists():
            with st.expander("🔬 Per-PII-type error analysis"):
                per_type=pd.read_csv(by_type,keep_default_na=False).astype(str)
                st.dataframe(per_type,width="stretch",hide_index=True)
                st.download_button("Download per-type metrics CSV",by_type.read_bytes(),"local_pii_shield_evaluation_by_type.csv","text/csv")
        st.info("Interpretation note: metrics depend on the automatically labelled synthetic corpus (labels are recorded by the generator) and overlap-based span matching. A gate PASS does not prove anonymity; review false positives, false negatives, residual leakage, utility and latency.")
    st.markdown("#### 📐 Required research measures")
    st.write("Precision · Recall · F1-score · residual labelled-PII leakage · utility-term retention · blocked documents · mean processing latency")


def render_audit():
    st.markdown("### 🧾 Audit & privacy centre")
    st.caption("The audit trail is designed to record metadata only—not original filenames, resume text, or detected values.")
    audit=Path("data/audit.jsonl")
    if audit.exists():
        records=[json.loads(x) for x in audit.read_text(encoding="utf-8").splitlines() if x.strip()]
        if records:
            df=pd.DataFrame(records); st.dataframe(df,width="stretch",hide_index=True)
            st.download_button("⬇️ Export metadata-only audit log",audit.read_bytes(),"audit_metadata.jsonl","application/x-ndjson")
            st.metric("Audit events",len(records))
    else: st.info("No audit events have been recorded yet.")
    st.markdown("#### 🔑 Access log")
    st.caption("Who signed in, who viewed an original resume and why. Usernames are staff accounts; no resume content is stored.")
    if ACCESS_LOG_PATH.exists():
        access=[json.loads(x) for x in ACCESS_LOG_PATH.read_text(encoding="utf-8").splitlines() if x.strip()]
        if access:
            st.dataframe(pd.DataFrame(access[::-1]),width="stretch",hide_index=True)
            st.download_button("⬇️ Export access log",ACCESS_LOG_PATH.read_bytes(),"access_log.jsonl","application/x-ndjson")
    else: st.info("No access events have been recorded yet.")
    render_user_management()
    st.markdown("#### 🔒 Privacy and governance guardrails")
    st.markdown("- Original resumes are extracted and processed locally.\n- Only text that passes the second-pass gateway is eligible for local Ollama analysis.\n- Detection-engine failures and residual PII must fail closed.\n- Audit events store file type, random ID, counts, categories and outcome—not source values.\n- Human recruiters retain all decisions; the model does not rank, accept or reject candidates.\n- Role-based access: Recruiters see sanitized text only; only a Privacy Officer can reveal original text, after password re-entry and a recorded reason.\n- Passwords are stored as salted PBKDF2-HMAC-SHA256 hashes; 5 failed sign-ins lock an account for 5 minutes; sessions end after 15 minutes of inactivity.\n- Synthetic resumes only; de-identification does not guarantee anonymity.")
    st.markdown("#### ⚠️ Known prototype limitations")
    st.markdown("- Scanned/image-only PDFs are not OCR processed.\n- Name detection and quasi-identifier detection are imperfect.\n- Prompt-injection phrase matching is a warning signal, not a complete defence.\n- Accounts are local to this computer: no single sign-on, multi-factor authentication, encrypted storage or production deployment controls.\n- Original text is held in server memory for the session so a Privacy Officer can review it; it is cleared on sign-out or timeout.")

def render_user_management():
    user,role=current_user()
    if not can(role,"manage_users"): return
    st.markdown("#### 👥 User management")
    st.dataframe(pd.DataFrame(list_users()),width="stretch",hide_index=True)
    c1,c2=st.columns(2)
    with c1:
        with st.form("add_user",clear_on_submit=True):
            st.markdown("**Add a user**")
            new_user=st.text_input("Username (lowercase)")
            new_role=st.selectbox("Role",list(ROLES),format_func=lambda k:ROLES[k])
            new_pw=st.text_input(f"Temporary password (min {MIN_PASSWORD_LENGTH} characters, letters + numbers)",type="password")
            if st.form_submit_button("➕ Create user"):
                try:
                    create_user(new_user,new_pw,new_role)
                    write_access_event("USER_CREATED",user,role,target_user=new_user.strip().lower())
                    st.success(f"Created {new_user.strip().lower()} ({ROLES[new_role]})."); st.rerun()
                except ValueError as exc: st.error(str(exc))
    with c2:
        with st.form("change_user",clear_on_submit=True):
            st.markdown("**Disable, enable or reset a user**")
            names=[u["username"] for u in list_users()]
            target=st.selectbox("User",names)
            action=st.radio("Action",["Disable","Enable","Reset password"],horizontal=True)
            reset_pw=st.text_input("New password (for reset only)",type="password")
            if st.form_submit_button("Apply"):
                try:
                    if action=="Disable":
                        if target==user: raise ValueError("You cannot disable your own account.")
                        set_active(target,False); write_access_event("USER_DISABLED",user,role,target_user=target)
                    elif action=="Enable":
                        set_active(target,True); write_access_event("USER_ENABLED",user,role,target_user=target)
                    else:
                        reset_password(target,reset_pw); write_access_event("PASSWORD_RESET",user,role,target_user=target)
                    st.success(f"{action} applied to {target}."); st.rerun()
                except ValueError as exc: st.error(str(exc))


def sign_out(action="LOGOUT"):
    user,role=current_user()
    if user: write_access_event(action,user,role)
    for key in list(st.session_state.keys()):
        del st.session_state[key]   # clears originals, results and the session itself


def require_login():
    """Stop the page unless a valid, non-expired session exists."""
    now=datetime.now(timezone.utc)
    if st.session_state.get("auth_user"):
        if session_expired(st.session_state.get("last_activity"),now):
            sign_out("SESSION_TIMEOUT")
            st.session_state["login_notice"]=f"Signed out after {SESSION_IDLE_MINUTES} minutes of inactivity."
        else:
            st.session_state["last_activity"]=now
            return
    _,mid,_=st.columns([1,1.3,1])
    with mid:
        if not users_exist():
            st.markdown("### 🔐 First-time setup")
            st.info("No accounts exist yet. Create the first **Privacy Officer** account. That account can then add Recruiter accounts from the Audit & privacy page.")
            with st.form("first_admin"):
                u=st.text_input("Username (lowercase)")
                p1=st.text_input(f"Password (min {MIN_PASSWORD_LENGTH} characters, letters + numbers)",type="password")
                p2=st.text_input("Confirm password",type="password")
                if st.form_submit_button("Create Privacy Officer account",type="primary"):
                    if p1!=p2: st.error("Passwords do not match.")
                    else:
                        try:
                            create_user(u,p1,"privacy_officer")
                            write_access_event("USER_CREATED",u.strip().lower(),"privacy_officer",target_user=u.strip().lower())
                            st.success("Account created. Sign in below."); st.rerun()
                        except ValueError as exc: st.error(str(exc))
            st.stop()
        st.markdown("### 🔐 Sign in")
        notice=st.session_state.pop("login_notice",None)
        if notice: st.info(notice)
        with st.form("login"):
            u=st.text_input("Username")
            p=st.text_input("Password",type="password")
            if st.form_submit_button("Sign in",type="primary",width="stretch"):
                ok,role,message=verify(u,p)
                name=u.strip().lower()
                if ok:
                    st.session_state.update(auth_user=name,auth_role=role,last_activity=now)
                    write_access_event("LOGIN_SUCCESS",name,role); st.rerun()
                else:
                    known={x["username"] for x in list_users()}
                    # Unknown names are not stored: people sometimes type a password into the username box.
                    write_access_event("LOGIN_FAILED",name if name in known else "(unknown)"); st.error(message)
        st.caption("Accounts are stored locally as salted password hashes. 5 failed attempts lock an account for 5 minutes.")
    st.stop()


require_login()
USER,ROLE=current_user()

# ----------------------------- sidebar -------------------------------------
with st.sidebar:
    st.markdown(f"**👤 {USER}** · {ROLES[ROLE]}")
    if st.button("🚪 Sign out",width="stretch"):
        sign_out(); st.rerun()
    st.divider()
    st.markdown("## 🧭 Navigation")
    page=st.radio("Workspace",allowed_pages(ROLE),label_visibility="collapsed")
    st.divider(); st.markdown("### 🤖 Ollama connection")
    model=st.text_input("Model name",value=st.session_state.get("ollama_model",DEFAULT_MODEL),help="Default: llama3.2:3b (the model you previously tested successfully).")
    st.session_state["ollama_model"]=model
    if st.button("🔌 Check local connection",width="stretch"): st.session_state["ollama_status"]=ollama_status()
    status=st.session_state.get("ollama_status")
    if status:
        if status["connected"]:
            st.success("Connected to local Ollama")
            st.caption("Installed: "+(", ".join(status["models"]) if status["models"] else "No models found"))
        else: st.error(status["error"])
    else: st.caption("Check connection to discover installed local models.")
    st.divider(); st.caption("🧪 Academic prototype · synthetic resumes only · human oversight required")

if page=="Overview":
    st.markdown("### 👋 Welcome to your privacy-first recruitment workbench")
    st.write("Local PII Shield reduces unnecessary exposure of personal information before AI-assisted resume analysis. It is a research prototype—not an automated hiring system.")
    cols=st.columns(4)
    for col,icon,title,desc in zip(cols,["📄","🔎","🛡️","👤"],["Local ingestion","PII protection","Fail-closed gateway","Human oversight"],["TXT · PDF · DOCX","Presidio + spaCy + Canadian rules","Second scan before LLM","Recruiter makes every decision"]):
        with col: st.markdown(f'<div class="step"><div style="font-size:1.8rem">{icon}</div><b>{title}</b><p class="small-note">{desc}</p></div>',unsafe_allow_html=True)
    st.markdown("#### 🔄 End-to-end working model")
    flow=st.columns(4)
    flow_items=[("1 · Upload","TXT / PDF / DOCX"),("2 · Extract + detect","Local extraction · PII scan"),("3 · Redact + validate","Typed placeholders · second scan"),("4 · Decision gateway","PASS → injection guard → Ollama · BLOCK → audit + manual review")]
    for col,(head,body) in zip(flow,flow_items):
        with col: st.markdown(f'<div class="panel"><b>{head}</b><p class="small-note">{body}</p></div>',unsafe_allow_html=True)
    st.info("The privacy gateway is fail-closed: if the detector is unavailable or configured PII remains, the resume must not reach the LLM.")
    st.markdown("#### 👥 Who can see what")
    st.dataframe(pd.DataFrame([
        {"Capability":"Upload and scan resumes","Recruiter":"✅","Privacy Officer":"✅"},
        {"Capability":"View sanitized resume and PII categories","Recruiter":"✅","Privacy Officer":"✅"},
        {"Capability":"Local Ollama analysis and protected downloads","Recruiter":"✅","Privacy Officer":"✅"},
        {"Capability":"Reveal original resume (password + reason, logged)","Recruiter":"❌","Privacy Officer":"✅"},
        {"Capability":"Synthetic studio and evaluation lab","Recruiter":"❌","Privacy Officer":"✅"},
        {"Capability":"Audit log and user management","Recruiter":"❌","Privacy Officer":"✅"},
    ]),width="stretch",hide_index=True)
    st.markdown("#### 📌 Research questions")
    st.write("RQ1 · Do custom Canadian recognizers and second-pass validation reduce residual PII leakage?\n\nRQ2 · What utility and processing-time costs result from stronger redaction?\n\nRQ3 · How often does fail-closed blocking occur, and how many blocks are justified?")
elif page=="Resume workspace" and can(ROLE,"use_workspace"): render_workflow()
elif page=="Synthetic resume studio" and can(ROLE,"use_synthetic_studio"): render_synthetic_studio()
elif page=="Evaluation lab" and can(ROLE,"use_evaluation"): render_evaluation()
elif page=="Audit & privacy" and can(ROLE,"view_audit"): render_audit()
else: st.error("Your role does not have access to this page.")
