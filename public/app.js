(() => {
  const $ = (id) => document.getElementById(id);
  const form = $('analyze-form'), btn = $('submit-btn'), status = $('status');
  const report = $('report-card');
  const session = { total: 0, high: 0, drafts: 0, items: [] };
  let mode = 'text', imageObjectUrl = null, latestReport = null, reportQrDataUrl = null;
  const esc = (s) => String(s ?? '');
  const MAX_TEXT = 30000;
  const CERT_RECIPIENT = 'cert-incident@yourcompany.org';
  function renderEngineResults(engines, combined) {
    const host = $('engine-results');
    host.replaceChildren();
    const list = [];
    if (combined) list.push({name:'PhishLens combined verdict',category:'Evidence-based aggregation',status:'complete',verdict:combined.verdict || combined.risk_level || 'Incomplete',details:combined.summary || combined.caveat || ''});
    if (Array.isArray(engines)) list.push(...engines);
    const completeCount = list.filter(e => e.status === 'complete').length;
    $('engine-count').textContent = completeCount + ' COMPLETE';
    list.forEach(engine => {
      const card = document.createElement('article'); card.className = 'engine-card';
      const head = document.createElement('div'); head.className = 'engine-card-head';
      const nameWrap = document.createElement('div');
      const name = document.createElement('div'); name.className = 'engine-name'; name.textContent = String(engine.name || 'Unknown engine');
      const category = document.createElement('div'); category.className = 'engine-category'; category.textContent = String(engine.category || 'Scanner');
      nameWrap.append(name, category);
      const badge = document.createElement('span'); badge.className = 'engine-status ' + String(engine.status || 'error');
      const statusLabels = {complete:'Completed', partial:'Partial', unavailable:'Unavailable', not_checked:'Not checked', error:'Error'};
      badge.textContent = statusLabels[engine.status] || 'Unverified';
      head.append(nameWrap, badge);
      const verdict = document.createElement('div'); verdict.className = 'engine-verdict' + (engine.verdict === 'Malicious' ? ' malicious' : engine.verdict === 'Clean' ? ' clean' : ''); verdict.textContent = String(engine.verdict || 'Unverified');
      const details = document.createElement('div'); details.className = 'engine-detail'; details.textContent = String(engine.details || 'No details supplied.');
      card.append(head, verdict, details);
      if (engine.detections) { const count = document.createElement('div'); count.className = 'engine-category'; count.textContent = 'Detections: ' + String(engine.detections); card.append(count); }
      if (Array.isArray(engine.url_results) && engine.url_results.length) {
        const urls = document.createElement('div'); urls.className = 'engine-detail';
        urls.textContent = engine.url_results.map(item => String(item.verdict) + ': ' + String(item.url)).join(' · ');
        card.append(urls);
      }
      host.append(card);
    });
    if (!list.length) { const empty = document.createElement('div'); empty.className = 'engine-empty'; empty.textContent = 'No engine results were returned.'; host.append(empty); }
    $('engine-caveat').textContent = combined?.caveat || 'No-match results are not proof of safety. Unavailable engines did not scan this artifact.';
  }

  async function fileToBase64(file) {
    const bytes = new Uint8Array(await file.arrayBuffer());
    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
    return btoa(binary);
  }

  function setStatus(message, error = false) {
    status.textContent = message;
    status.className = error ? 'status error' : 'status';
  }
  function fillList(id, values, empty) {
    const list = $(id); list.replaceChildren();
    const safeValues = Array.isArray(values) && values.length ? values : [empty];
    safeValues.forEach((value) => { const li = document.createElement('li'); li.textContent = esc(value); list.appendChild(li); });
  }
  function updateMetrics() {
    $('metric-total').textContent = String(session.total).padStart(2, '0');
    $('metric-high').textContent = String(session.high).padStart(2, '0');
    $('metric-drafts').textContent = String(session.drafts).padStart(2, '0');
    $('queue-count').textContent = session.items.length + (session.items.length === 1 ? ' ITEM' : ' ITEMS');
  }
  function renderQueue(item) {
    const queue = $('queue');
    if (!session.items.length) queue.replaceChildren();
    const row = document.createElement('div'); row.className = 'queue-row';
    const level = String(item.level).toLowerCase();
    const priority = document.createElement('div');
    priority.className = 'priority ' + (['high','critical'].includes(level) ? 'red' : level === 'medium' ? '' : 'blue');
    const detail = document.createElement('div');
    const title = document.createElement('div'); title.className = 'qtitle'; title.textContent = item.level + ' risk · Score ' + item.score;
    const meta = document.createElement('div'); meta.className = 'qmeta'; meta.textContent = new Date().toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'}) + ' · ' + item.mode + ' analysis';
    detail.append(title, meta);
    const badge = document.createElement('span'); badge.className = 'qstatus ' + (['high','critical'].includes(level) ? '' : 'blue'); badge.textContent = 'DRAFT READY';
    row.append(priority, detail, badge); queue.prepend(row);
    session.items.unshift(item); session.items = session.items.slice(0, 8);
    while (queue.children.length > 8) queue.lastElementChild.remove();
  }
  async function copyDraft() {
    const draft = $('draft-text').textContent;
    try { await navigator.clipboard.writeText(draft); setStatus('Incident draft copied to clipboard.'); }
    catch { const range = document.createRange(); range.selectNodeContents($('draft-text')); const selection = window.getSelection(); selection.removeAllRanges(); selection.addRange(range); setStatus('Draft selected. Use Ctrl/Cmd+C to copy.'); }
  }
  function loadScript(src, globalName) {
    return new Promise((resolve, reject) => {
      if (window[globalName]) return resolve(window[globalName]);
      let script = document.querySelector('script[data-lib="' + globalName + '"]');
      if (!script) { script = document.createElement('script'); script.src = src; script.async = true; script.dataset.lib = globalName; document.head.appendChild(script); }
      script.addEventListener('load', () => window[globalName] ? resolve(window[globalName]) : reject(new Error('Required browser library did not load.')), {once:true});
      script.addEventListener('error', () => reject(new Error('Could not load the file-processing library. Check your connection and retry.')), {once:true});
    });
  }
  async function downloadReportPdf() {
    if (!latestReport) { setStatus('Run an assessment before downloading a report.', true); return; }
    const downloadButton = $('download-pdf');
    downloadButton.disabled = true;
    try {
      setStatus('Preparing PDF report…');
      const jspdf = await loadScript('https://cdnjs.cloudflare.com/ajax/libs/jspdf/2.5.1/jspdf.umd.min.js', 'jspdf');
      const PDF = jspdf.jsPDF;
      const doc = new PDF({unit:'mm', format:'a4'});
      const margin = 16, pageWidth = doc.internal.pageSize.getWidth(), pageHeight = doc.internal.pageSize.getHeight();
      const usableWidth = pageWidth - margin * 2;
      let y = 18;
      const addText = (text, size = 10, style = 'normal', gap = 2) => {
        doc.setFont('helvetica', style); doc.setFontSize(size);
        const lines = doc.splitTextToSize(String(text ?? ''), usableWidth);
        const lineHeight = size * 0.42;
        if (y + lines.length * lineHeight > pageHeight - margin) { doc.addPage(); y = margin; }
        doc.text(lines, margin, y); y += lines.length * lineHeight + gap;
      };
      doc.setTextColor(8, 127, 140);
      addText('PhishLens Security Operations', 17, 'bold', 3);
      doc.setTextColor(24, 35, 56);
      addText('AI-assisted threat assessment report', 12, 'bold', 4);
      addText('Generated: ' + latestReport.date, 9, 'normal', 3);
      addText('Input type: ' + latestReport.mode.toUpperCase(), 9, 'normal', 4);
      addText('Risk level: ' + latestReport.level + '    Score: ' + latestReport.score + ' / 10', 13, 'bold', 4);
      addText('Summary', 11, 'bold', 1);
      addText(latestReport.analysis.summary || 'No summary supplied.', 10, 'normal', 4);
      addText('Observed warning signs', 11, 'bold', 1);
      (latestReport.analysis.warning_signs || ['No specific warning signs returned.']).forEach((item, i) => addText((i + 1) + '. ' + item, 9, 'normal', 1));
      y += 2;
      addText('Recommended actions', 11, 'bold', 1);
      (latestReport.analysis.recommended_actions || ['Review the artifact using approved procedures.']).forEach((item, i) => addText((i + 1) + '. ' + item, 9, 'normal', 1));
      y += 2;
      addText('Supporting security checks', 11, 'bold', 1);
      (latestReport.engines || []).forEach((engine) => addText(engine.name + ' — ' + engine.status + ' — ' + engine.verdict + ': ' + (engine.details || ''), 8, 'normal', 1));
      if (latestReport.combined?.caveat) addText(latestReport.combined.caveat, 8, 'italic', 2);
      addText('CERT incident email draft (manual sending only)', 11, 'bold', 1);
      addText(latestReport.draft, 8, 'normal', 3);
      doc.setTextColor(100, 112, 130);
      addText('AI output may be incomplete or incorrect. Verify findings. This PDF is generated locally in your browser; no email has been sent.', 8, 'italic', 2);
      if (reportQrDataUrl) {
        if (y + 48 > pageHeight - margin) { doc.addPage(); y = margin; }
        addText('QR report reference (metadata and content hash only)', 9, 'bold', 1);
        doc.addImage(reportQrDataUrl, 'PNG', margin, y, 38, 38); y += 41;
        addText('This QR does not contain or open the submitted suspicious URL.', 8, 'italic', 2);
      }
      const safeName = 'phishlens-report-' + new Date().toISOString().slice(0,10) + '.pdf';
      doc.save(safeName);
      setStatus('PDF report downloaded.');
    } catch (error) { setStatus(error.message || 'Could not generate the PDF. Retry or use Copy CERT draft.', true); }
    finally { downloadButton.disabled = false; }
  }
  function openEmailDraft() {
    if (!latestReport) { setStatus('Run an assessment to prepare the CERT email draft.', true); return; }
    const confirmed = window.confirm('Defensive incident-reporting draft\n\nThis prepares a report about a suspected phishing campaign for a security team or CERT to investigate and help protect others. It is AI-assisted, not a legal finding.\n\nThe CERT destination is fixed in PhishLens. Review the evidence and remove information you are not authorized to disclose. PhishLens will NOT send this email. Continue to your email app?');
    if (!confirmed) return;
    const subject = '[PhishLens] Suspected Phishing Campaign — ' + latestReport.level + ' Risk';
    // Keep mailto URLs manageable; the full draft remains available in the report for copying.
    const body = latestReport.draft.length > 4500 ? latestReport.draft.slice(0, 4500) + '\n\n[Draft shortened for email-app compatibility. Open the full draft in PhishLens and use Copy CERT draft.]' : latestReport.draft;
    window.location.href = 'mailto:' + encodeURIComponent(latestReport.recipientEmail) + '?subject=' + encodeURIComponent(subject) + '&body=' + encodeURIComponent(body);
    setStatus('Email app opened with a draft. Review the evidence and send manually if appropriate.');
  }
  function setMode(nextMode) {
    mode = nextMode; $('analysis-mode').value = mode;
    document.querySelectorAll('.source-tab').forEach(tab => {
      const active = tab.dataset.mode === mode;
      tab.classList.toggle('active', active); tab.setAttribute('aria-selected', String(active));
    });
    document.querySelectorAll('.source-pane').forEach(pane => { pane.hidden = pane.dataset.pane !== mode; });
    const labels = {text:'Run threat assessment  →', image:'Extract and analyze image  →', pdf:'Extract and analyze PDF  →', url:'Analyze suspicious URL  →', qr:'Decode and analyze QR  →'};
    btn.textContent = labels[mode];
  }
  document.querySelectorAll('.source-tab').forEach(tab => tab.addEventListener('click', () => setMode(tab.dataset.mode)));
  const customProviderDefaults = {gemini:'gemini-2.5-flash',openai:'gpt-4.1-mini',anthropic:'claude-3-7-sonnet-latest',openrouter:'openai/gpt-4.1-mini',groq:'llama-3.3-70b-versatile',deepseek:'deepseek-chat',mistral:'mistral-small-latest',xai:'grok-3-mini'};
  $('use-custom-ai-api').addEventListener('change', () => {
    $('custom-key-panel').hidden = !$('use-custom-ai-api').checked;
    if (!$('use-custom-ai-api').checked) $('custom-ai-api-key').value = '';
  });
  $('custom-ai-provider').addEventListener('change', () => {
    $('custom-ai-model').value = customProviderDefaults[$('custom-ai-provider').value] || '';
  });

  $('image-file').addEventListener('change', () => {
    const file = $('image-file').files[0], preview = $('image-preview');
    preview.hidden = !file; preview.textContent = '';
    if (imageObjectUrl) URL.revokeObjectURL(imageObjectUrl);
    imageObjectUrl = null;
    if (!file) return;
    if (!file.type.startsWith('image/')) { setStatus('Choose a supported image file.', true); $('image-file').value=''; preview.hidden=true; return; }
    if (file.size > 8 * 1024 * 1024) { setStatus('Image is larger than the 8 MB limit.', true); $('image-file').value=''; preview.hidden=true; return; }
    imageObjectUrl = URL.createObjectURL(file);
    const img = document.createElement('img'); img.src = imageObjectUrl; img.alt = 'Selected suspicious email screenshot'; img.style.cssText = 'max-width:100%;max-height:180px;display:block;border-radius:5px;margin-bottom:7px';
    const label = document.createElement('div'); label.textContent = file.name + ' · ' + (file.size / 1024 / 1024).toFixed(2) + ' MB';
    preview.append(img, label); setStatus('Image selected. OCR will run in your browser.');
  });
  $('pdf-file').addEventListener('change', () => {
    const file = $('pdf-file').files[0], preview = $('pdf-preview');
    preview.hidden = !file; preview.textContent = '';
    if (!file) return;
    if (file.type !== 'application/pdf' && !file.name.toLowerCase().endsWith('.pdf')) { setStatus('Choose a PDF document.', true); $('pdf-file').value=''; preview.hidden=true; return; }
    if (file.size > 10 * 1024 * 1024) { setStatus('PDF is larger than the 10 MB limit.', true); $('pdf-file').value=''; preview.hidden=true; return; }
    preview.textContent = file.name + ' · ' + (file.size / 1024 / 1024).toFixed(2) + ' MB · Up to 12 pages will be extracted.';
    setStatus('PDF selected. Text will be extracted in your browser.');
  });

  $('qr-file').addEventListener('change', async () => {
    const file = $('qr-file').files[0], preview = $('qr-preview');
    preview.hidden = !file; preview.textContent = ''; $('qr-decoded').value = '';
    if (!file) return;
    if (!file.type.startsWith('image/')) { setStatus('Choose a QR-code image.', true); $('qr-file').value=''; preview.hidden=true; return; }
    if (file.size > 8 * 1024 * 1024) { setStatus('QR image is larger than the 8 MB limit.', true); $('qr-file').value=''; preview.hidden=true; return; }
    try {
      setStatus('Loading QR decoder…');
      const jsQR = await loadScript('https://cdn.jsdelivr.net/npm/jsqr@1.4.0/dist/jsQR.js', 'jsQR');
      const bitmap = await createImageBitmap(file);
      const canvas = document.createElement('canvas');
      const scale = Math.min(1, 1800 / Math.max(bitmap.width, bitmap.height));
      canvas.width = Math.max(1, Math.round(bitmap.width * scale)); canvas.height = Math.max(1, Math.round(bitmap.height * scale));
      const ctx = canvas.getContext('2d', {willReadFrequently:true});
      ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
      const pixels = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const decoded = jsQR(pixels.data, pixels.width, pixels.height, {inversionAttempts:'attemptBoth'});
      bitmap.close(); canvas.width = 0; canvas.height = 0;
      if (!decoded || !decoded.data) throw new Error('No readable QR code found. Try a sharper, well-lit image with the full QR visible.');
      $('qr-decoded').value = decoded.data.slice(0, 30000);
      preview.textContent = file.name + ' · QR decoded. Review the content below; no link was opened.';
      setStatus('QR decoded locally. Nothing was opened or fetched.');
    } catch (error) { setStatus(error.message || 'Could not decode this QR image.', true); }
  });

  async function makeReportQr(report) {
    const host = $('report-qr'); host.replaceChildren(); reportQrDataUrl = null;
    const qrLib = await loadScript('https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js', 'QRCode');
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(report.content));
    const hash = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
    const reference = 'PhishLens incident report reference\nGenerated: ' + report.date + '\nRisk: ' + report.level + ' (' + report.score + '/10)\nInput type: ' + report.mode.toUpperCase() + '\nSubmitted-content SHA-256: ' + hash + '\nThis QR contains metadata only; it is not a URL.';
    new qrLib(host, {text:reference,width:160,height:160,colorDark:'#111b2b',colorLight:'#ffffff',correctLevel:qrLib.CorrectLevel.M});
    const canvas = host.querySelector('canvas');
    const img = host.querySelector('img');
    if (canvas) reportQrDataUrl = canvas.toDataURL('image/png');
    else if (img) {
      if (!img.complete) await new Promise(resolve => { img.onload = resolve; img.onerror = resolve; });
      if (img.naturalWidth) reportQrDataUrl = img.src;
    }
    if (!reportQrDataUrl) throw new Error('The report QR could not be generated.');
  }

  async function extractImageText(file) {
    setStatus('Loading OCR engine…');
    const Tesseract = await loadScript('https://cdn.jsdelivr.net/npm/tesseract.js@5/dist/tesseract.min.js', 'Tesseract');
    setStatus('Reading image text with OCR…');
    const result = await Tesseract.recognize(file, 'eng', { logger: (m) => { if (m.status === 'recognizing text' && Number.isFinite(m.progress)) setStatus('Reading image text… ' + Math.round(m.progress * 100) + '%'); } });
    return String(result?.data?.text || '').trim();
  }
  async function extractPdfText(file) {
    setStatus('Loading PDF text extractor…');
    const pdfjsLib = await loadScript('https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.min.js', 'pdfjsLib');
    pdfjsLib.GlobalWorkerOptions.workerSrc = 'https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.worker.min.js';
    const bytes = await file.arrayBuffer();
    const pdf = await pdfjsLib.getDocument({data: bytes}).promise;
    const chunks = [];
    const pages = Math.min(pdf.numPages, 12);
    for (let i = 1; i <= pages; i++) {
      setStatus('Extracting PDF text… page ' + i + ' of ' + pages);
      const page = await pdf.getPage(i);
      const content = await page.getTextContent();
      let extractedPageText = content.items.map(item => item.str || '').join(' ').trim();
      if (extractedPageText.replace(/\\s/g, '').length < 12) {
        setStatus('Scanned PDF detected. Running OCR on page ' + i + ' of ' + pages + '…');
        const Tesseract = await loadScript('https://cdn.jsdelivr.net/npm/tesseract.js@5/dist/tesseract.min.js', 'Tesseract');
        const viewport = page.getViewport({ scale: 1.35 });
        const canvas = document.createElement('canvas');
        canvas.width = Math.ceil(viewport.width); canvas.height = Math.ceil(viewport.height);
        const context = canvas.getContext('2d');
        await page.render({ canvasContext: context, viewport }).promise;
        const ocr = await Tesseract.recognize(canvas, 'eng', { logger: (m) => { if (m.status === 'recognizing text' && Number.isFinite(m.progress)) setStatus('OCR page ' + i + '… ' + Math.round(m.progress * 100) + '%'); } });
        extractedPageText = String(ocr?.data?.text || '').trim();
        canvas.width = 0; canvas.height = 0;
      }
      chunks.push('[PDF page ' + i + ']\n' + (extractedPageText || '[No readable text extracted from this page.]'));
    }
    if (pdf.numPages > pages) chunks.push('[Note: only the first 12 of ' + pdf.numPages + ' pages were processed.]');
    return chunks.join('\n\n').trim();
  }
  function makeDraft(analysis, officialEmail, recipientEmail, content, sourceMode, engines = [], combined = null) {
    const level = esc(analysis.risk_level || 'Unknown'), score = Number(analysis.risk_score);
    return [
      'To: ' + recipientEmail,
      'Subject: [PhishLens] Suspected Phishing Incident — ' + level + ' Risk (' + sourceMode.toUpperCase() + ')',
      '', 'Hello CERT Incident Response Team,',
      '', 'Purpose: Defensive incident reporting. This draft shares observed indicators of a suspected phishing campaign for review and protection.',
      'Please validate the evidence and recipient before taking action. This AI-assisted report is not a legal finding or proof of wrongdoing.',
      '', 'Input type: ' + sourceMode.toUpperCase(),
      'Risk Level: ' + level,
      'Risk Score: ' + (Number.isFinite(score) ? score : 'Unknown') + '/10',
      'Official Notification Email: ' + officialEmail,
      '', 'AI Analysis Summary:', esc(analysis.summary || 'No summary supplied.'),
      '', 'Warning Signs:',
      ...(Array.isArray(analysis.warning_signs) && analysis.warning_signs.length ? analysis.warning_signs.map(x => '- ' + esc(x)) : ['- None listed']),
      '', 'Recommended Actions:',
      ...(Array.isArray(analysis.recommended_actions) && analysis.recommended_actions.length ? analysis.recommended_actions.map(x => '- ' + esc(x)) : ['- Review the artifact using approved incident-response procedures']),
      '', 'Supporting Security Checks:',
      ...(Array.isArray(engines) && engines.length ? engines.map(e => '- ' + esc(e.name) + ': ' + esc(e.status) + ' / ' + esc(e.verdict) + ' — ' + esc(e.details || '').slice(0, 240)) : ['- No engine results supplied']),
      '', 'Combined Verdict: ' + esc(combined?.verdict || combined?.risk_level || analysis.risk_level || 'Unknown'),
      'Assessment note: ' + esc(combined?.caveat || 'AI-assisted triage; independently verify findings.'),
      '', 'Extracted/submitted content (untrusted; do not open links or attachments):', content,
      '', 'This report was generated with AI assistance and requires analyst validation before action.',
      '', 'Regards,', 'PhishLens Security Operations'
    ].join('\n');
  }

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const officialEmail = $('official-email').value.trim();
    const recipientEmail = CERT_RECIPIENT;
    const useCustomAiApi = $('use-custom-ai-api').checked;
    const customAiProvider = $('custom-ai-provider').value;
    const customAiModel = $('custom-ai-model').value.trim();
    const customAiApiKey = $('custom-ai-api-key').value.trim();
    let content = '', scanFile = null;
    if (useCustomAiApi && (!customAiApiKey || !customAiModel)) { setStatus('Choose a provider and enter its API key and model ID, or turn off the optional provider setting.', true); return; }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(officialEmail)) { setStatus('Enter a valid organization contact email address.', true); return; }
    // The fixed CERT destination is defined once at the top of this file.
    btn.disabled = true; report.classList.remove('show');
    try {
      if (mode === 'text') {
        content = $('email-content').value.trim();
        if (!content) throw new Error('Paste the suspicious email or message first.');
      } else if (mode === 'image') {
        const file = $('image-file').files[0];
        if (!file) throw new Error('Choose an image screenshot first.');
        if (file.size > 8 * 1024 * 1024) throw new Error('Image is larger than the 8 MB limit.');
        scanFile = file;
        content = '[Source: image screenshot; text extracted locally using OCR]\n' + await extractImageText(file);
        if (content.replace(/\s/g,'').length < 8) throw new Error('Very little text was detected. Try a clearer screenshot or use Email / Text mode.');
      } else if (mode === 'pdf') {
        const file = $('pdf-file').files[0];
        if (!file) throw new Error('Choose a PDF file first.');
        if (file.size > 10 * 1024 * 1024) throw new Error('PDF is larger than the 10 MB limit.');
        scanFile = file;
        content = '[Source: PDF document; text extracted locally]\n' + await extractPdfText(file);
        if (content.replace(/\s/g,'').length < 8) throw new Error('No readable text was found. This may be a scanned PDF; use OCR on its pages or paste the text manually.');
      } else if (mode === 'url') {
        const raw = $('suspicious-url').value.trim();
        let parsed;
        try { parsed = new URL(raw); } catch { throw new Error('Enter a valid full URL beginning with http:// or https://.'); }
        if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) throw new Error('Only HTTP/HTTPS links without embedded credentials are accepted.');
        content = '[Source: URL submitted as text only. The URL was NOT visited or fetched]\nSubmitted URL: ' + raw;
      } else if (mode === 'qr') {
        const decoded = $('qr-decoded').value.trim();
        const file = $('qr-file').files[0];
        if (!decoded || !file) throw new Error('Upload a QR-code image and decode its contents first.');
        if (file.size > 8 * 1024 * 1024) throw new Error('QR image is larger than the 8 MB limit.');
        scanFile = file;
        content = '[Source: QR code decoded locally; contents were NOT opened or fetched]\nDecoded QR contents:\n' + decoded;
      }
      if (content.length > MAX_TEXT) content = content.slice(0, MAX_TEXT) + '\n[Content truncated at the 30,000-character analysis limit.]';
      setStatus('Submitting ' + mode.toUpperCase() + ' content to the configured AI provider…');
      btn.textContent = 'Analyzing…';
      setStatus('Creating one consolidated report from the selected AI provider and available security checks…');
      const fileScan = scanFile ? { filename: scanFile.name, mime_type: scanFile.type || (mode === 'pdf' ? 'application/pdf' : 'image/png'), base64: await fileToBase64(scanFile) } : null;
      const response = await fetch((window.__HATCHABLE__?.api || '/api') + '/analyze', {
        method: 'POST', headers: {'Content-Type':'application/json'},
        body: JSON.stringify({official_email: officialEmail, email_content: content, analysis_mode: mode, output_language: $('analysis-language').value, url_reputation_optin: $('threat-intel-optin').checked, custom_ai_provider: useCustomAiApi ? customAiProvider : '', custom_ai_model: useCustomAiApi ? customAiModel : '', custom_ai_api_key: useCustomAiApi ? customAiApiKey : '', file_scan: fileScan})
      });
      const data = await response.json().catch(() => ({}));
      if (data.engines) renderEngineResults(data.engines, data.combined);
      if (!response.ok) {
        if (data.engines) {
          latestReport = null;
          $('download-pdf').disabled = true; $('open-email').disabled = true; $('copy-draft-top').disabled = true; $('copy-draft').disabled = true; $('download-qr').disabled = true;
          $('risk-badge').textContent = 'Scan incomplete'; $('risk-badge').className = 'riskbadge medium';
          $('score').replaceChildren(document.createTextNode('—'));
          $('summary').textContent = data.error || 'No AI engine returned a usable report. Review the engine statuses and configure providers.';
          $('full-details').open = false; report.classList.add('show');
          setStatus(data.error || 'Analysis incomplete.', true);
          return;
        }
        throw new Error(data.error || 'Analysis failed. Please retry.');
      }
      if (!data.analysis) throw new Error('The analyzer returned an unexpected response.');
      $('download-pdf').disabled = false; $('open-email').disabled = false; $('copy-draft-top').disabled = false; $('copy-draft').disabled = false; $('download-qr').disabled = false;
      const a = data.analysis, level = esc(a.risk_level || 'Unknown'), score = Number(a.risk_score);
      $('risk-badge').textContent = level + ' risk';
      $('risk-badge').className = 'riskbadge ' + (['medium','high','critical'].includes(level.toLowerCase()) ? level.toLowerCase() : '');
      $('score').replaceChildren(document.createTextNode(Number.isFinite(score) ? String(score) : '—'));
      const small = document.createElement('small'); small.textContent = ' / 10'; $('score').append(small);
      $('summary').textContent = esc(a.summary || 'No summary supplied.');
      fillList('warnings', a.warning_signs, 'No specific warning signs were returned.');
      fillList('actions-list', a.recommended_actions, 'No specific actions were returned.');
      try {
        const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(content));
        const contentHash = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
        await fetch((window.__HATCHABLE__?.api || '/api') + '/incidents', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({source_mode:mode,risk_level:a.risk_level,risk_score:Number(a.risk_score),summary:a.summary,warning_signs:a.warning_signs,recommended_actions:a.recommended_actions,official_email:officialEmail,content_sha256:contentHash}) });
      } catch (historyError) { console.warn('Incident history was not saved.'); }
      const draftText = makeDraft(a, officialEmail, recipientEmail, content, mode, data.engines || [], data.combined || null);
      $('draft-text').textContent = draftText;
      latestReport = {analysis:a, officialEmail, recipientEmail, content, mode, level, score:Number.isFinite(score) ? score : '—', draft:draftText, date:new Date().toLocaleString(), engines:data.engines || [], combined:data.combined || null};
      try { await makeReportQr(latestReport); } catch (qrError) { $('report-qr').textContent = 'QR generation unavailable. Check your connection and retry.'; console.warn('Report QR generation failed.'); }
      $('full-details').open = false;
      const mascot = $('mascot-celebration');
      mascot.classList.remove('celebrate');
      void mascot.offsetWidth;
      mascot.classList.add('celebrate');
      session.total++; if (['high','critical'].includes(level.toLowerCase())) session.high++; session.drafts++;
      renderQueue({level, score: Number.isFinite(score) ? score : '—', mode}); updateMetrics();
      $('report-meta').textContent = 'Generated ' + new Date().toLocaleString() + ' · ' + mode.toUpperCase() + ' · one consolidated assessment';
      report.classList.add('show'); report.scrollIntoView({behavior:'smooth',block:'start'});
      setStatus('Analysis complete. Validate findings before escalating.');
    } catch (error) { setStatus(error.message || 'Unexpected error during analysis.', true); }
    finally { $('custom-ai-api-key').value = ''; $('use-custom-ai-api').checked = false; $('custom-key-panel').hidden = true; btn.disabled = false; const labels = {text:'Run threat assessment  →', image:'Extract and analyze image  →', pdf:'Extract and analyze PDF  →', url:'Analyze suspicious URL  →', qr:'Decode and analyze QR  →'}; btn.textContent = labels[mode]; }
  });

  $('clear-btn').addEventListener('click', () => {
    form.reset(); $('image-preview').hidden = true; $('pdf-preview').hidden = true; $('qr-preview').hidden = true; $('qr-decoded').value = ''; $('report-qr').replaceChildren(); reportQrDataUrl = null;
    if (imageObjectUrl) { URL.revokeObjectURL(imageObjectUrl); imageObjectUrl = null; }
    setMode('text'); setStatus('Form cleared. Ready for analyst input.');
  });
  $('copy-draft').addEventListener('click', copyDraft);
  $('download-qr').addEventListener('click', () => {
    if (!reportQrDataUrl || !latestReport) { setStatus('Run an analysis and wait for its report QR to be generated.', true); return; }
    const link = document.createElement('a'); link.href = reportQrDataUrl; link.download = 'phishlens-report-reference.png'; link.click();
    setStatus('Report-reference QR downloaded. It contains metadata and a content hash, not the suspicious URL.');
  });
  $('copy-draft-top').addEventListener('click', copyDraft);
  $('download-pdf').addEventListener('click', downloadReportPdf);
  $('open-email').addEventListener('click', openEmailDraft);
  $('logout-btn').addEventListener('click', async () => {
    const logoutButton = $('logout-btn');
    logoutButton.disabled = true;
    setStatus('Signing out…');
    try {
      const response = await fetch('/api/auth/sign-out', { method: 'POST', credentials: 'same-origin', headers: { 'Accept': 'application/json' } });
      if (!response.ok) throw new Error('Sign-out request was rejected.');
      window.location.replace('/login');
    } catch {
      logoutButton.disabled = false;
      setStatus('Could not sign out. Please retry.', true);
    }
  });
  const profileToggle = $('profile-toggle'), profileMenu = $('profile-menu');
  if (profileToggle && profileMenu) {
    const editor = $('profile-editor');
    const displayNameInput = $('profile-display-name');
    const displayNameLabel = $('profile-display-name-label');
    const profileStatus = $('profile-status');
    const avatarFileInput = $('profile-avatar-file');
    const avatarUrlInput = $('profile-avatar-url');
    const avatarUploadButton = $('upload-profile-avatar-btn');
    const avatarPreview = $('profile-avatar-preview');
    let avatarSource = '';
    profileToggle.dataset.initials = profileToggle.textContent || 'U';

    const showAvatarPreview = url => {
      if (!avatarPreview) return;
      if (!url) { avatarPreview.removeAttribute('src'); avatarPreview.hidden = true; return; }
      const previewImage = new Image();
      previewImage.onload = () => { avatarPreview.src = url; avatarPreview.hidden = false; };
      previewImage.onerror = () => { avatarPreview.removeAttribute('src'); avatarPreview.hidden = true; };
      previewImage.src = url;
    };
    const applyAvatar = url => {
      if (!url) {
        profileToggle.style.backgroundImage = '';
        profileToggle.textContent = profileToggle.dataset.initials || 'U';
        showAvatarPreview('');
        return;
      }
      const image = new Image();
      image.onload = () => {
        profileToggle.style.backgroundImage = 'url("' + url.replace(/"/g, '%22') + '")';
        profileToggle.textContent = '';
        showAvatarPreview(url);
      };
      image.onerror = () => {
        profileToggle.style.backgroundImage = '';
        profileToggle.textContent = profileToggle.dataset.initials || 'U';
        showAvatarPreview('');
      };
      image.src = url;
    };
    const setProfileStatus = (message, isError = false) => {
      if (!profileStatus) return;
      profileStatus.textContent = message;
      profileStatus.classList.toggle('error', isError);
    };
    const refreshProfile = async () => {
      const response = await fetch('/api/profile', { credentials: 'same-origin', headers: { 'Accept': 'application/json' } });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || 'Could not load your profile.');
      const name = typeof data.display_name === 'string' ? data.display_name.trim() : '';
      if (displayNameLabel) {
        displayNameLabel.textContent = name;
        displayNameLabel.hidden = !name;
      }
      avatarSource = data.avatar_source || '';
      applyAvatar(data.avatar_url || '');
      return data;
    };
    const refreshDisplayName = async () => {
      try { await refreshProfile(); }
      catch (error) { if (displayNameLabel) displayNameLabel.hidden = true; }
    };
    const resizeImage = async file => {
      const objectUrl = URL.createObjectURL(file);
      try {
        const image = new Image();
        await new Promise((resolve, reject) => {
          image.onload = resolve;
          image.onerror = () => reject(new Error('That image could not be opened. Try another photo.'));
          image.src = objectUrl;
        });
        const scale = Math.min(1, 512 / Math.max(image.naturalWidth, image.naturalHeight));
        const canvas = document.createElement('canvas');
        canvas.width = Math.max(1, Math.round(image.naturalWidth * scale));
        canvas.height = Math.max(1, Math.round(image.naturalHeight * scale));
        const context = canvas.getContext('2d');
        if (!context) throw new Error('Image resizing is not supported in this browser.');
        context.drawImage(image, 0, 0, canvas.width, canvas.height);
        const blob = await new Promise(resolve => canvas.toBlob(resolve, 'image/jpeg', 0.82));
        if (!blob) throw new Error('Could not resize that image. Try another photo.');
        if (blob.size > 1024 * 1024) throw new Error('That photo is still too large. Choose a smaller image.');
        return blob;
      } finally { URL.revokeObjectURL(objectUrl); }
    };
    const closeProfileMenu = (returnFocus = false) => {
      profileMenu.hidden = true;
      profileToggle.setAttribute('aria-expanded', 'false');
      if (returnFocus) profileToggle.focus();
    };
    profileToggle.addEventListener('click', () => {
      const opening = profileMenu.hidden;
      profileMenu.hidden = !opening;
      profileToggle.setAttribute('aria-expanded', String(opening));
      if (opening) refreshDisplayName();
    });
    $('edit-profile-btn').addEventListener('click', async () => {
      editor.hidden = false;
      setProfileStatus('Loading profile…');
      try {
        const data = await refreshProfile();
        displayNameInput.value = data.display_name || '';
        avatarUrlInput.value = data.avatar_source === 'url' ? (data.avatar_url || '') : '';
        showAvatarPreview(data.avatar_url || '');
        setProfileStatus('');
        displayNameInput.focus();
      } catch (error) {
        setProfileStatus(error.message || 'Could not load your profile.', true);
      }
    });
    avatarUrlInput.addEventListener('input', () => {
      if (avatarUrlInput.value.trim()) {
        avatarSource = 'url';
        showAvatarPreview(avatarUrlInput.value.trim());
      }
    });
    avatarUploadButton.addEventListener('click', async () => {
      const file = avatarFileInput.files && avatarFileInput.files[0];
      if (!file) { setProfileStatus('Choose a photo from your Mac first.', true); return; }
      avatarUploadButton.disabled = true;
      setProfileStatus('Resizing and uploading photo…');
      try {
        const blob = await resizeImage(file);
        const formData = new FormData();
        formData.append('file', blob, 'profile.jpg');
        const response = await fetch('/api/profile-avatar', {
          method: 'POST', credentials: 'same-origin', body: formData,
          headers: { 'Accept': 'application/json' }
        });
        const data = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(data.error || 'Could not upload your profile picture.');
        avatarSource = 'upload';
        avatarUrlInput.value = '';
        applyAvatar(data.avatar_url || '');
        setProfileStatus('Profile picture uploaded and saved.');
      } catch (error) {
        setProfileStatus(error.message || 'Could not upload your profile picture.', true);
      } finally { avatarUploadButton.disabled = false; }
    });
    $('cancel-profile-btn').addEventListener('click', () => {
      editor.hidden = true;
      setProfileStatus('');
    });
    editor.addEventListener('submit', async event => {
      event.preventDefault();
      const saveButton = $('save-profile-btn');
      saveButton.disabled = true;
      setProfileStatus('Saving…');
      try {
        const payload = { display_name: displayNameInput.value };
        if (avatarSource === 'url') payload.avatar_url = avatarUrlInput.value.trim();
        const response = await fetch('/api/profile', {
          method: 'PATCH', credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
          body: JSON.stringify(payload)
        });
        const data = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(data.error || 'Could not save your profile.');
        displayNameInput.value = data.display_name;
        if (displayNameLabel) {
          displayNameLabel.textContent = data.display_name;
          displayNameLabel.hidden = false;
        }
        avatarSource = data.avatar_source || avatarSource;
        applyAvatar(data.avatar_url || (avatarSource === 'upload' ? undefined : ''));
        setProfileStatus('Profile saved.');
      } catch (error) {
        setProfileStatus(error.message || 'Could not save your profile.', true);
      } finally { saveButton.disabled = false; }
    });
    document.addEventListener('click', event => {
      if (!profileMenu.hidden && !event.target.closest('.profile-wrap')) closeProfileMenu();
    });
    document.addEventListener('keydown', event => {
      if (event.key === 'Escape' && !profileMenu.hidden) closeProfileMenu(true);
    });
  }
  $('nav-analyze').addEventListener('click', () => $('triage-panel').scrollIntoView({behavior:'smooth',block:'start'}));
  async function loadIncidentHistory() {
    const panel = $('incident-history-panel'), list = $('incident-history-list');
    panel.style.display = 'block'; list.textContent = 'Loading saved incidents…';
    panel.scrollIntoView({behavior:'smooth',block:'start'});
    try {
      const response = await fetch((window.__HATCHABLE__?.api || '/api') + '/incidents');
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || 'History is available to the project owner only.');
      list.replaceChildren();
      if (!data.incidents?.length) { list.textContent = 'No saved incidents yet. Successful analyses will appear here.'; return; }
      data.incidents.forEach(item => {
        const row = document.createElement('div'); row.className = 'queue-row';
        const stripe = document.createElement('div'); stripe.className = 'priority ' + (['High','Critical'].includes(item.risk_level) ? 'red' : item.risk_level === 'Medium' ? '' : 'blue');
        const detail = document.createElement('div');
        const title = document.createElement('div'); title.className = 'qtitle'; title.textContent = item.risk_level + ' risk · ' + item.risk_score + '/10 · ' + item.source_mode.toUpperCase();
        const meta = document.createElement('div'); meta.className = 'qmeta'; meta.textContent = new Date(item.created_at).toLocaleString() + ' · ' + item.status + ' · ' + item.id;
        const summary = document.createElement('div'); summary.className = 'qmeta'; summary.textContent = item.summary;
        detail.append(title, meta, summary);
        const controls = document.createElement('div'); controls.style.display='grid'; controls.style.gap='5px';
        const select = document.createElement('select'); select.className='input'; ['New','Under Review','Reported','Resolved'].forEach(s=>{const o=document.createElement('option');o.value=s;o.textContent=s;o.selected=s===item.status;select.append(o)});
        const notes = document.createElement('input'); notes.className='input'; notes.placeholder='Analyst notes'; notes.value=item.analyst_notes || '';
        const save = document.createElement('button'); save.className='btn'; save.textContent='Save'; save.addEventListener('click', async()=>{save.disabled=true;try{const r=await fetch((window.__HATCHABLE__?.api || '/api')+'/incidents',{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:item.id,status:select.value,analyst_notes:notes.value})});const d=await r.json();if(!r.ok)throw new Error(d.error||'Could not update incident');setStatus('Incident status updated.');}catch(e){setStatus(e.message,true)}finally{save.disabled=false}});
        controls.append(select,notes,save); row.append(stripe,detail,controls); list.append(row);
      });
    } catch (error) { list.textContent = error.message + ' Sign in as the project owner and retry.'; }
  }
  $('refresh-incidents').addEventListener('click', loadIncidentHistory);
  $('nav-reports').addEventListener('click', loadIncidentHistory);
  $('nav-settings').addEventListener('click', () => { window.location.href = '/admin'; });
  updateMetrics();
})();