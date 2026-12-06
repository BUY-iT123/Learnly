import { chmod, mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { GridFSBucket } from 'mongodb';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';

const storageModes = new Set(['mongodb', 'local']);

function assertStorageKey(key) {
  if (typeof key !== 'string' || !key || key.includes('\\') || key.startsWith('/') || key.split('/').some(part => !part || part === '.' || part === '..')) {
    throw new Error('Invalid private storage key.');
  }
}

function storageModeFromEnvironment() {
  const configured = String(process.env.STORAGE_MODE || '').trim().toLowerCase();
  const mode = configured || (process.env.NODE_ENV === 'production' ? 'mongodb' : 'local');
  if (!storageModes.has(mode)) throw new Error('STORAGE_MODE must be either mongodb or local.');
  return mode;
}

export class LocalBookStorage {
  constructor(root = process.env.BOOK_STORAGE_DIR || path.resolve(process.cwd(), '.private-books')) {
    this.root = path.resolve(root);
  }

  resolveKey(key) {
    assertStorageKey(key);
    const fullPath = path.resolve(this.root, key);
    if (!fullPath.startsWith(`${this.root}${path.sep}`)) throw new Error('Invalid private storage key.');
    return fullPath;
  }

  async put(key, data) {
    const destination = this.resolveKey(key);
    const directory = path.dirname(destination);
    await mkdir(directory, { recursive: true, mode: 0o700 });
    const temporary = `${destination}.${randomUUID()}.tmp`;
    try {
      await writeFile(temporary, data, { flag: 'wx', mode: 0o600 });
      await rename(temporary, destination);
      if (process.platform !== 'win32') await chmod(destination, 0o600);
    } catch (error) {
      await rm(temporary, { force: true }).catch(() => {});
      throw error;
    }
    return key;
  }

  async get(key) {
    return readFile(this.resolveKey(key));
  }

  async remove(key) {
    await rm(this.resolveKey(key), { force: true });
  }

  async removeBook(bookId) {
    const directory = path.dirname(this.resolveKey(`books/${bookId}/.sentinel`));
    await rm(directory, { recursive: true, force: true });
  }
}

export class MongoGridFSBookStorage {
  constructor(db) {
    this.bucket = new GridFSBucket(db, { bucketName: 'book_assets' });
    this.files = db.collection('book_assets.files');
    this.ready = this.files.createIndex({ filename: 1, uploadDate: -1 });
  }

  async put(key, data) {
    assertStorageKey(key);
    await this.ready;
    const bytes = Buffer.isBuffer(data) ? data : Buffer.from(data);
    const upload = this.bucket.openUploadStream(key, { contentType: 'application/octet-stream' });
    try {
      await pipeline(Readable.from([bytes]), upload);
      const saved = await this.files.findOne({ _id: upload.id });
      if (!saved || saved.length !== bytes.length) throw new Error(`GridFS did not store the complete asset: ${key}`);
    } catch (error) {
      await this.bucket.delete(upload.id).catch(() => {});
      throw error;
    }

    const previous = await this.files.find({ filename: key, _id: { $ne: upload.id } }).project({ _id: 1 }).toArray();
    for (const file of previous) await this.bucket.delete(file._id);
    return key;
  }

  async get(key) {
    assertStorageKey(key);
    await this.ready;
    const file = await this.files.find({ filename: key }).sort({ uploadDate: -1, _id: -1 }).limit(1).next();
    if (!file) throw Object.assign(new Error(`Private book asset not found: ${key}`), { code: 'ENOENT' });
    const chunks = [];
    for await (const chunk of this.bucket.openDownloadStream(file._id)) chunks.push(chunk);
    return Buffer.concat(chunks, file.length);
  }

  async remove(key) {
    assertStorageKey(key);
    await this.ready;
    const files = await this.files.find({ filename: key }).project({ _id: 1 }).toArray();
    for (const file of files) await this.bucket.delete(file._id);
  }

  async removeBook(bookId) {
    const prefix = `books/${bookId}/`;
    assertStorageKey(`${prefix}.sentinel`);
    await this.ready;
    const files = await this.files.find({ filename: { $regex: `^${prefix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}` } }).project({ _id: 1 }).toArray();
    for (const file of files) await this.bucket.delete(file._id);
  }
}

let activeStorage;

export async function configureBookStorage(db, mode = storageModeFromEnvironment()) {
  if (!storageModes.has(mode)) throw new Error('STORAGE_MODE must be either mongodb or local.');
  if (mode === 'mongodb') {
    activeStorage = new MongoGridFSBookStorage(db);
    await activeStorage.ready;
  } else {
    activeStorage = new LocalBookStorage();
  }
  return mode;
}

function currentStorage() {
  if (!activeStorage) throw new Error('Book storage has not been configured.');
  return activeStorage;
}

export const bookStorage = {
  put: (...args) => currentStorage().put(...args),
  get: (...args) => currentStorage().get(...args),
  remove: (...args) => currentStorage().remove(...args),
  removeBook: (...args) => currentStorage().removeBook(...args),
};
