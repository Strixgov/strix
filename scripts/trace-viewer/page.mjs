/** The offline page: read files the person picks, run the verifier core, show its report. */
import { checkpointWarning, exitCodeFor, openPack, readerKeys, renderHtml, verifyTrace } from '../lib/verify-trace-core.mjs';

/** The browser stand-in, exposed so tests compare the bundled copy with Node. */
export * as nodeShim from './node-shim.mjs';

/** @param {Map<string, Uint8Array>} files by path inside the pack */
export async function checkFiles(files, reader = {}) {
  const at = [...files.keys()].filter((k) => k === 'trace-pack.json' || k.endsWith('/trace-pack.json'));
  if (at.length !== 1) throw new Error(at.length ? 'More than one trace-pack.json was given. Choose one pack folder.' : 'No trace-pack.json here. Choose the whole pack folder.');
  const base = at[0].slice(0, -'trace-pack.json'.length);
  const { pack, bytes } = openPack(files.get(at[0]), (p) => {
    if (!files.has(base + p)) throw new Error('absent');
    return files.get(base + p);
  });
  const { out, notes } = await verifyTrace({ pack, bytes, reader });
  return { out, notes, pack, exitCode: exitCodeFor(out), html: renderHtml(out, pack) };
}

if (typeof document !== 'undefined' && document.getElementById('pick')) {
  const $ = (id) => document.getElementById(id);
  let files = null;
  const say = (t, bad) => {
    $('status').textContent = t;
    $('status').className = bad ? 'bad' : '';
  };
  const fit = () => {
    const doc = $('report').contentDocument;
    if ($('report').hidden || !doc?.body) return;
    // Measured from the content, not the frame, so it can shrink as well as grow.
    $('report').style.height = `${Math.ceil(doc.body.getBoundingClientRect().height) + 4}px`;
  };
  window.addEventListener('resize', fit);
  const show = async () => {
    $('report').hidden = true;
    document.body.classList.remove('done');
    if (!files) return;
    say('Checking\u2026 A long record can take a minute.');
    // Let the browser draw that line before the work starts.
    await new Promise((ok) => setTimeout(ok, 30));
    try {
      const reader = {};
      for (const [id, name] of [['keys', 'jwks'], ['issuers', 'registry']]) {
        const mine = $(id).files[0];
        if (mine) reader[name] = id === 'keys' ? readerKeys(await mine.text(), mine.name) : JSON.parse(await mine.text());
      }
      const r = await checkFiles(files, reader);
      const rep = $('report');
      // The report has no scripts and may run none; same-origin only lets this page read its height.
      rep.onload = fit;
      rep.hidden = false;
      document.body.classList.add('done');
      document.querySelector('label[for=pick]').textContent = 'Check another folder';
      rep.srcdoc = r.html;
      const short = checkpointWarning(r.out);
      if (!r.out.members.length) say('There are no records in this folder to check. That is not a pass.', true);
      else if (r.exitCode !== 0) say(`At least one record did not verify, or records contradict. ${short} Details below.`.replace('  ', ' '), true);
      else if (short) say(`Every record here verified. ${short}`, true);
      else say('Every record verified and no two records contradict. Read the limits at the end of the report.', false);
      window.__traceResult = r.out;
    } catch (e) {
      window.__traceResult = { error: e.message };
      say(`This pack cannot be used: ${e.message}`, true);
    }
  };
  const take = async (list) => {
    files = new Map(await Promise.all([...list].map(async ([path, f]) => [path, new Uint8Array(await f.arrayBuffer())])));
    await show();
  };
  $('pick').addEventListener('change', (e) => take([...e.target.files].map((f) => [f.webkitRelativePath || f.name, f])));
  $('keys').addEventListener('change', show);
  $('issuers').addEventListener('change', show);
  const walk = async (entry, path = '') => {
    if (entry.isFile) return [[path + entry.name, await new Promise((ok, no) => entry.file(ok, no))]];
    const r = entry.createReader();
    const out = [];
    for (;;) {
      const some = await new Promise((ok, no) => r.readEntries(ok, no));
      if (!some.length) return out;
      for (const e of some) out.push(...(await walk(e, `${path}${entry.name}/`)));
    }
  };
  document.addEventListener('dragover', (e) => {
    e.preventDefault();
    document.body.classList.add('over');
  });
  document.addEventListener('dragleave', (e) => e.relatedTarget || document.body.classList.remove('over'));
  document.addEventListener('drop', async (e) => {
    e.preventDefault();
    document.body.classList.remove('over');
    const entries = [...e.dataTransfer.items].map((i) => i.webkitGetAsEntry()).filter(Boolean);
    try {
      await take((await Promise.all(entries.map((x) => walk(x)))).flat());
    } catch (err) {
      say(`Those files could not be read: ${err.message}`, true);
    }
  });
}
