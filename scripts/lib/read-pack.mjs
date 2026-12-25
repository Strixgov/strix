/** Read a trace pack from disk: plain files inside the one folder, with messages a person can act on. */
import { lstatSync, readFileSync, statSync } from 'node:fs';
import { basename, join } from 'node:path';
import { openPack, plain, readerKeys, TracePackError } from './verify-trace-core.mjs';

const MAX_FILE = 256 * 1024 * 1024;

/** `path` may be the pack folder or the report folder around it. */
export function readPackFolder(path) {
  const shown = plain(path);
  const at = statSync(path, { throwIfNoEntry: false });
  if (!at) throw new TracePackError(`${shown} does not exist.`);
  if (!at.isDirectory()) throw new TracePackError(`${shown} is a file. ${/\.(zip|tgz|gz|tar)$/i.test(path) ? 'Unpack it first, then give the folder.' : 'Give the report folder that holds it.'}`);
  const file = (dir, name) => {
    const f = lstatSync(join(dir, name), { throwIfNoEntry: false });
    if (!f) throw new Error('absent');
    if (!f.isFile()) throw new Error('not a plain file');
    if (f.size > MAX_FILE) throw new TracePackError(`${plain(name)} is larger than ${MAX_FILE / 1048576} MB.`);
    return readFileSync(join(dir, name));
  };
  for (const dir of basename(path) === 'pack' ? [path] : [join(path, 'pack'), path]) {
    let main;
    try {
      main = file(dir, 'trace-pack.json');
    } catch (e) {
      if (e instanceof TracePackError || e?.code === 'EACCES') throw e;
      continue;
    }
    return { at: dir, packBytes: main, ...openPack(main, (p) => file(dir, p)) };
  }
  throw new TracePackError(`${shown} is not a report folder: it has no trace-pack.json.`);
}

/** The reader's own public keys: a key set, or the single public-jwk.json a gateway writes. */
export function readKeyFile(path) {
  let raw;
  try {
    raw = readFileSync(path, 'utf8');
  } catch {
    throw new TracePackError(`${plain(path)} cannot be read.`);
  }
  return readerKeys(raw, path);
}
