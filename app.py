import streamlit as st
import pikepdf
from pikepdf import Name, Dictionary, Array, PasswordError
import os
import tempfile
import tkinter.filedialog
import tkinter
from pathlib import Path

st.set_page_config(
    page_title="PDF 处理工具箱",
    page_icon=":material/picture_as_pdf:",
    layout="wide",
)

# ---------- session state init ----------
st.session_state.setdefault("analysis_done", False)
st.session_state.setdefault("analysis", {})
st.session_state.setdefault("output_path", "")
st.session_state.setdefault("processing_done", False)
st.session_state.setdefault("last_file_name", "")
st.session_state.setdefault("verified_password", "")
st.session_state.setdefault("password_verified", False)
st.session_state.setdefault("output_dir", str(Path.home() / "Desktop"))

# ---- sync pending directory pick from button ----
if st.session_state.get("_chosen_dir"):
    st.session_state.output_dir = st.session_state.pop("_chosen_dir")

# ---- ensure output_dir is never empty ----
if not st.session_state.output_dir:
    st.session_state.output_dir = str(Path.home() / "Desktop")

# ---------- helper functions ----------
def analyze_pdf(file_bytes, password=None):
    """Analyze a PDF and return findings."""
    result = {
        "pages": 0,
        "encrypted": False,
        "password_protected": False,
        "signed": False,
        "sig_flags": None,
        "has_stamp": False,
        "has_perms": False,
        "has_acroform": False,
        "form_fields": 0,
        "pdf_version": "",
        "file_size": len(file_bytes),
    }
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pdf") as tf:
        tf.write(file_bytes)
        tf.flush()
        tmp_path = tf.name

    try:
        kwargs = {}
        if password:
            kwargs["password"] = password
        pdf = pikepdf.open(tmp_path, **kwargs)
    except PasswordError:
        result["password_protected"] = True
        result["encrypted"] = True
        os.unlink(tmp_path)
        return result

    result["pages"] = len(pdf.pages)
    result["encrypted"] = pdf.is_encrypted
    result["pdf_version"] = pdf.pdf_version

    if "/AcroForm" in pdf.Root:
        result["has_acroform"] = True
        acroform = pdf.Root.AcroForm
        sf = acroform.get("/SigFlags", None)
        if sf is not None:
            result["signed"] = True
            result["sig_flags"] = int(sf)
        fields = acroform.get("/Fields", [])
        result["form_fields"] = len(fields)
        for f in fields:
            if str(f.get("/FT", "")) == "/Sig":
                result["signed"] = True
                ap = f.get("/AP", None)
                if ap and ap.get("/N", None):
                    result["has_stamp"] = True
                break

    if "/Perms" in pdf.Root:
        result["has_perms"] = True

    if not result["signed"]:
        for page in pdf.pages:
            if "/Annots" in page:
                for annot in page.Annots:
                    if str(annot.get("/Subtype", "")) == "/Widget" and str(annot.get("/FT", "")) == "/Sig":
                        result["signed"] = True
                        break

    pdf.close()
    os.unlink(tmp_path)
    return result


def remove_signature(input_bytes, keep_stamp=True, password=None):
    """Remove digital signature. If keep_stamp=True, preserve red stamp as image annotation."""
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pdf") as tf:
        tf.write(input_bytes)
        tf.flush()
        tmp_in = tf.name

    open_kwargs = {}
    if password:
        open_kwargs["password"] = password
    pdf = pikepdf.open(tmp_in, **open_kwargs)

    stamp_data = []
    if keep_stamp:
        for i, page in enumerate(pdf.pages):
            if "/Annots" in page:
                for annot in page.Annots:
                    subtype = str(annot.get("/Subtype", ""))
                    ft = str(annot.get("/FT", ""))
                    if subtype == "/Widget" and ft == "/Sig":
                        rect = annot.get("/Rect", None)
                        ap = annot.get("/AP", None)
                        if ap:
                            n_ap = ap.get("/N", None)
                            if n_ap is not None and "/Resources" in n_ap:
                                resources = n_ap.Resources
                                if "/XObject" in resources:
                                    for xobj_name in resources.XObject.keys():
                                        stamp_data.append((resources.XObject[xobj_name], rect, i))

    if "/AcroForm" in pdf.Root:
        acroform = pdf.Root.AcroForm
        fields = acroform.get("/Fields", [])
        new_fields = []
        for f in fields:
            if str(f.get("/FT", "")) == "/Sig":
                continue
            new_fields.append(f)
        acroform.Fields = Array(new_fields)
        if "/SigFlags" in acroform:
            del acroform.SigFlags

    if "/Perms" in pdf.Root:
        del pdf.Root.Perms

    for page in pdf.pages:
        if "/Annots" in page:
            new_annots = []
            for annot in page.Annots:
                subtype = str(annot.get("/Subtype", ""))
                ft = str(annot.get("/FT", ""))
                if subtype == "/Widget" and ft == "/Sig":
                    continue
                new_annots.append(annot)
            page.Annots = Array(new_annots)

    if keep_stamp:
        for xobj, rect, page_idx in stamp_data:
            page = pdf.pages[page_idx]
            r = [float(rect[0]), float(rect[1]), float(rect[2]), float(rect[3])]
            w = r[2] - r[0]
            h = r[3] - r[1]

            form_stream = pdf.make_stream(b"q 1 0 0 1 0 0 cm /Img0 Do Q")
            form_stream.Type = Name.XObject
            form_stream.Subtype = Name.Form
            form_stream.BBox = Array([0, 0, w, h])
            form_stream.Resources = pdf.make_indirect(Dictionary({
                "/XObject": Dictionary({"/Img0": xobj})
            }))

            stamp_annot = pdf.make_indirect(Dictionary({
                "/Type": Name.Annot,
                "/Subtype": Name.Stamp,
                "/Rect": rect,
                "/F": 4,
                "/AP": Dictionary({"/N": form_stream}),
            }))

            if "/Annots" in page:
                page.Annots.append(stamp_annot)
            else:
                page.Annots = Array([stamp_annot])

    out_tmp = tmp_in + "_out.pdf"
    pdf.save(out_tmp)
    pdf.close()

    with open(out_tmp, "rb") as f:
        out_bytes = f.read()

    os.unlink(tmp_in)
    os.unlink(out_tmp)
    return out_bytes


def decrypt_pdf(input_bytes, password=""):
    """Remove encryption from a password-protected PDF."""
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pdf") as tf:
        tf.write(input_bytes)
        tf.flush()
        tmp_in = tf.name

    pdf = pikepdf.open(tmp_in, password=password)
    out_tmp = tmp_in + "_decrypted.pdf"
    pdf.save(out_tmp)
    pdf.close()

    with open(out_tmp, "rb") as f:
        out_bytes = f.read()

    os.unlink(tmp_in)
    os.unlink(out_tmp)
    return out_bytes


# ---------- UI ----------
st.title("PDF 处理工具箱")
st.caption("上传 PDF → 检查分析 → 选择操作 → 一键处理")

# ---- Step 1: Upload ----
st.header("1. 上传 PDF 文件")
uploaded = st.file_uploader(
    "选择 PDF 文件",
    type=["pdf"],
    accept_multiple_files=False,
    label_visibility="collapsed",
)

if uploaded:
    # Reset analysis if file changed
    if uploaded.name != st.session_state.last_file_name:
        st.session_state.analysis_done = False
        st.session_state.analysis = {}
        st.session_state.processing_done = False
        st.session_state.password_verified = False
        st.session_state.verified_password = ""
        st.session_state.last_file_name = uploaded.name

    col_name, col_size = st.columns([3, 1])
    with col_name:
        st.write(f"**:material/description:** {uploaded.name}")
    with col_size:
        st.caption(f"{uploaded.size / 1024:.1f} KB")

    # ---- Step 2: Check ----
    st.space("small")
    col_btn, _ = st.columns([1, 4])
    with col_btn:
        check_clicked = st.button(
            ":material/search: 检查分析",
            type="primary",
            use_container_width=True,
        )

    if check_clicked:
        st.session_state.password_verified = False
        st.session_state.verified_password = ""
        with st.spinner("正在分析 PDF..."):
            file_bytes = uploaded.getvalue()
            analysis = analyze_pdf(file_bytes)
            st.session_state.analysis = analysis
            st.session_state.analysis_done = True
            st.session_state.processing_done = False

    if st.session_state.analysis_done:
        a = st.session_state.analysis

        # ---- Password gate: show BEFORE results ----
        if a["password_protected"] and not st.session_state.password_verified:
            st.space("small")
            with st.container(border=True):
                st.warning(
                    "**:material/lock: 此 PDF 有打开密码保护，请输入密码以查看详情。**",
                    icon=":material/lock:",
                )
                col_pwd, col_btn_pwd = st.columns([3, 1])
                with col_pwd:
                    entered_password = st.text_input(
                        "PDF 打开密码",
                        type="password",
                        key="pdf_password_input",
                        placeholder="请输入 PDF 打开密码",
                        label_visibility="collapsed",
                    )
                with col_btn_pwd:
                    verify_clicked = st.button(
                        ":material/vpn_key: 验证密码",
                        type="primary",
                        use_container_width=True,
                    )

                if verify_clicked:
                    if not entered_password:
                        st.error("请输入密码。", icon=":material/warning:")
                    else:
                        with st.spinner("正在验证密码..."):
                            file_bytes = uploaded.getvalue()
                            full_analysis = analyze_pdf(file_bytes, password=entered_password)
                            if full_analysis["password_protected"]:
                                st.error("密码错误，请重试。", icon=":material/close:")
                            else:
                                st.session_state.analysis = full_analysis
                                st.session_state.verified_password = entered_password
                                st.session_state.password_verified = True
                                st.success("密码正确！", icon=":material/check_circle:")
                                st.rerun()

        # ---- Step 3: Show results ----
        if not a["password_protected"] or st.session_state.password_verified:
            st.space("small")
            st.header("2. 检查结果")

            with st.container(border=True):
                c1, c2, c3, c4 = st.columns(4)
                with c1:
                    signed = a["signed"]
                    label = "已签名" if signed else "未签名"
                    st.metric("签名状态", label)
                    if signed:
                        st.badge("已签名", icon=":material/warning:", color="orange")
                    else:
                        st.badge("未签名", icon=":material/check_circle:", color="green")

                with c2:
                    if st.session_state.password_verified:
                        st.metric("加密状态", "已解除")
                        st.badge("已解除", icon=":material/lock_open:", color="green")
                    elif a["encrypted"]:
                        st.metric("加密状态", "已加密")
                        st.badge("已加密", icon=":material/lock:", color="red")
                    else:
                        st.metric("加密状态", "未加密")
                        st.badge("未加密", icon=":material/lock_open:", color="green")

                with c3:
                    st.metric("页数", str(a["pages"]))
                with c4:
                    st.metric("PDF 版本", a["pdf_version"])

                with st.expander("详细信息", icon=":material/info:"):
                    d1, d2 = st.columns(2)
                    with d1:
                        st.write(f"**签名标记 (SigFlags):** {a['sig_flags']}")
                        st.write(f"**含权限设置 (/Perms):** {'是' if a['has_perms'] else '否'}")
                        st.write(f"**含 AcroForm:** {'是' if a['has_acroform'] else '否'}")
                    with d2:
                        st.write(f"**表单字段数:** {a['form_fields']}")
                        st.write(f"**含印章外观:** {'是' if a['has_stamp'] else '否'}")
                        st.write(f"**文件大小:** {a['file_size'] / 1024:.1f} KB")

            # ---- Step 4: Options ----
            st.space("small")
            st.header("3. 选择处理操作")

            available_options = []
            option_labels = {}
            option_descriptions = {}

            if a["signed"]:
                available_options.append("remove_sig_keep_stamp")
                option_labels["remove_sig_keep_stamp"] = "移除数字签名（保留签名图案）"
                option_descriptions["remove_sig_keep_stamp"] = "删除签名字段，提取签名外观并重新贴回为普通图片注释"

                available_options.append("remove_sig_no_stamp")
                option_labels["remove_sig_no_stamp"] = "移除数字签名（不保留签名图案）"
                option_descriptions["remove_sig_no_stamp"] = "直接删除签名字段及签名图案外观"

            if st.session_state.password_verified:
                available_options.append("decrypt")
                option_labels["decrypt"] = "解除加密并保存"
                option_descriptions["decrypt"] = "生成无需密码的 PDF 副本"

            if not available_options:
                st.info("未检测到需要处理的问题，PDF 可正常编辑。", icon=":material/check_circle:")
            else:
                selected = {}
                for opt in available_options:
                    selected[opt] = st.checkbox(
                        f"**{option_labels[opt]}**",
                        help=option_descriptions[opt],
                    )
                    st.caption(option_descriptions[opt])

                # ---- Step 5: Output directory ----
                st.space("small")
                st.header("4. 输出目录")

                col_dir, col_btn = st.columns([4, 1])
                with col_dir:
                    output_dir = st.text_input(
                        "文件输出路径",
                        key="output_dir",
                        label_visibility="collapsed",
                    )
                with col_btn:
                    if st.button(":material/folder_open: 选择目录", use_container_width=True):
                        root = tkinter.Tk()
                        root.withdraw()
                        root.attributes("-topmost", True)
                        chosen = tkinter.filedialog.askdirectory(
                            initialdir=st.session_state.output_dir,
                            title="选择输出目录",
                        )
                        root.destroy()
                        if chosen:
                            st.session_state._chosen_dir = chosen
                            st.rerun()

                st.caption(f"处理后文件将保存到: :material/folder: `{st.session_state.output_dir}`")

                # ---- Step 6: Run ----
                st.space("small")
                st.header("5. 执行")
                run_clicked = st.button(
                    ":material/play_arrow: 运行",
                    type="primary",
                    use_container_width=True,
                )

                if run_clicked:
                    if not any(selected.values()):
                        st.warning("请至少选择一项操作。", icon=":material/warning:")
                    else:
                        progress = st.progress(0)
                        status = st.status("正在处理...", expanded=True)

                        file_bytes = uploaded.getvalue()
                        current_bytes = file_bytes
                        step_count = sum(1 for v in selected.values() if v)
                        step_idx = 0
                        errors = []
                        pwd = st.session_state.verified_password or None

                        # Decrypt first if selected
                        if selected.get("decrypt"):
                            step_idx += 1
                            status.write("正在进行: 解除加密...")
                            try:
                                current_bytes = decrypt_pdf(current_bytes, password=pwd)
                                status.write("解密成功 ✅")
                            except PasswordError:
                                errors.append("密码错误，无法解密")
                                status.write("解密失败 ❌")
                            progress.progress(step_idx / step_count)

                        # Remove sig (keep stamp)
                        if selected.get("remove_sig_keep_stamp"):
                            step_idx += 1
                            status.write("正在进行: 移除签名（保留红章）...")
                            try:
                                current_bytes = remove_signature(current_bytes, keep_stamp=True, password=pwd)
                                status.write("移除签名（保留红章）✅")
                            except Exception as e:
                                errors.append(f"移除签名失败: {e}")
                                status.write("移除签名失败 ❌")
                            progress.progress(step_idx / step_count)

                        # Remove sig (no stamp)
                        if selected.get("remove_sig_no_stamp"):
                            step_idx += 1
                            status.write("正在进行: 移除签名（不保留红章）...")
                            try:
                                current_bytes = remove_signature(current_bytes, keep_stamp=False, password=pwd)
                                status.write("移除签名（不保留红章）✅")
                            except Exception as e:
                                errors.append(f"移除签名失败: {e}")
                                status.write("移除签名失败 ❌")
                            progress.progress(step_idx / step_count)

                        if not errors:
                            base_name = Path(uploaded.name).stem
                            out_dir = st.session_state.output_dir
                            output_path = os.path.join(out_dir, f"{base_name}_processed.pdf")
                            if os.path.exists(output_path):
                                counter = 1
                                while os.path.exists(output_path):
                                    output_path = os.path.join(
                                        out_dir, f"{base_name}_processed_{counter}.pdf"
                                    )
                                    counter += 1

                            os.makedirs(out_dir, exist_ok=True)
                            with open(output_path, "wb") as f:
                                f.write(current_bytes)

                            st.session_state.output_path = output_path
                            st.session_state.processing_done = True
                            status.update(label="处理完成！", state="complete", expanded=False)
                        else:
                            status.update(label="处理出错", state="error", expanded=True)

                        progress.progress(1.0)

            # ---- Show result ----
            if st.session_state.processing_done and st.session_state.output_path:
                st.space("small")
                out = st.session_state.output_path
                with st.container(border=True):
                    st.success("处理完成！", icon=":material/check_circle:")
                    c1, c2 = st.columns([3, 1])
                    with c1:
                        st.write(f"**:material/description:** `{out}`")
                        st.caption(f"文件大小: {os.path.getsize(out) / 1024:.1f} KB")
                    with c2:
                        with open(out, "rb") as f:
                            st.download_button(
                                label=":material/download: 下载文件",
                                data=f,
                                file_name=os.path.basename(out),
                                mime="application/pdf",
                                type="primary",
                                use_container_width=True,
                            )

else:
    st.space("large")
    with st.container(horizontal_alignment="center"):
        st.markdown("#### 请上传 PDF 文件开始")
        st.caption("支持检查签名、加密状态，一键解除限制")
