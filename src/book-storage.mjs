import { chmod, mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { randomUUID } from 'node:crypto';

/**
 * Private storage boundary for book assets. Keep keys relative and opaque so the
 * backend can swap this adapter for an R2 implementation without changing routes.
 */
export class LocalBookStorage {
  constructor(root = process.env.BOOK_STORAGE_DIR || path.resolve(process.cwd(), '.private-books')) {
    this.root = path.resolve(root);
  }

  resolveKey(key) {
    if (typeof key !== 'string' || !key || key.includes('\\') || key.startsWith('/')) throw new Error('Invalid private storage key.');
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

export const bookStorage = new LocalBookStorage();
