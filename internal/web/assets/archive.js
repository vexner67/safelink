// ZIP with stored entries: assemble authenticated files locally without recompressing them.
const encoder = new TextEncoder();
const crcTable = Uint32Array.from({ length: 256 }, (_, value) => {
  for (let bit = 0; bit < 8; bit++) value = (value >>> 1) ^ (value & 1 ? 0xedb88320 : 0);
  return value >>> 0;
});
async function checksum(body, signal) {
  const bytes = new Uint8Array(await body.arrayBuffer());
  let crc = 0xffffffff;
  try {
    for (let start = 0; start < bytes.length; start += 1024 * 1024) {
      signal?.throwIfAborted();
      const end = Math.min(start + 1024 * 1024, bytes.length);
      for (let i = start; i < end; i++) crc = (crc >>> 8) ^ crcTable[(crc ^ bytes[i]) & 255];
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
    signal?.throwIfAborted();
    return (crc ^ 0xffffffff) >>> 0;
  } finally {
    bytes.fill(0);
  }
}
function header(length, fields) {
  const bytes = new Uint8Array(length);
  const view = new DataView(bytes.buffer);
  for (const [offset, size, value] of fields) {
    if (size === 4) view.setUint32(offset, value, true);
    else view.setUint16(offset, value, true);
  }
  return bytes;
}
export async function archiveFiles(files, signal) {
  const parts = [],
    directory = [];
  const originalNames = new Set(files.map((file) => file.name));
  const usedNames = new Set();
  let offset = 0,
    directorySize = 0;
  for (const file of files) {
    signal?.throwIfAborted();
    let name = file.name;
    if (usedNames.has(name)) {
      const dot = name.lastIndexOf('.');
      const stem = dot > 0 ? name.slice(0, dot) : name;
      const extension = dot > 0 ? name.slice(dot) : '';
      let number = 2;
      do {
        name = `${stem} (${number++})${extension}`;
      } while (usedNames.has(name) || originalNames.has(name));
    }
    usedNames.add(name);
    const filename = encoder.encode(name);
    const crc = await checksum(file.body, signal);
    const size = file.body.size;
    const local = header(30, [
      [0, 4, 0x04034b50],
      [4, 2, 20],
      [6, 2, 0x0800],
      [12, 2, 33],
      [14, 4, crc],
      [18, 4, size],
      [22, 4, size],
      [26, 2, filename.length],
    ]);
    const central = header(46, [
      [0, 4, 0x02014b50],
      [4, 2, 20],
      [6, 2, 20],
      [8, 2, 0x0800],
      [14, 2, 33],
      [16, 4, crc],
      [20, 4, size],
      [24, 4, size],
      [28, 2, filename.length],
      [42, 4, offset],
    ]);
    parts.push(local, filename, file.body);
    directory.push(central, filename);
    offset += local.length + filename.length + size;
    directorySize += central.length + filename.length;
  }
  signal?.throwIfAborted();
  const end = header(22, [
    [0, 4, 0x06054b50],
    [8, 2, files.length],
    [10, 2, files.length],
    [12, 4, directorySize],
    [16, 4, offset],
  ]);
  return {
    name: 'safelink.zip',
    body: new Blob([...parts, ...directory, end], { type: 'application/zip' }),
  };
}
