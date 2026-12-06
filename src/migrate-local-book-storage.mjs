import 'dotenv/config';
import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { MongoClient } from 'mongodb';
import { bookStorage, configureBookStorage } from './book-storage.mjs';

if (!process.env.MONGODB_URI) throw new Error('MONGODB_URI is required to migrate book assets.');

const root = path.resolve(process.env.BOOK_STORAGE_DIR || path.resolve(process.cwd(), '.private-books'));
const mongo = new MongoClient(process.env.MONGODB_URI, { serverSelectionTimeoutMS: 10000 });

function digest(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

async function listFiles(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const fullPath = path.join(directory, entry.name);
    if (entry.isSymbolicLink()) throw new Error(`Refusing to migrate a symbolic link: ${fullPath}`);
    if (entry.isDirectory()) files.push(...await listFiles(fullPath));
    else if (entry.isFile()) files.push(fullPath);
    else throw new Error(`Unsupported item in private book storage: ${fullPath}`);
  }
  return files;
}

function formatBytes(bytes) {
  return `${bytes} bytes (${(bytes / 1024 / 1024).toFixed(2)} MiB)`;
}

try {
  await mongo.connect();
  const db = mongo.db(process.env.MONGODB_DB || 'learnly');
  await configureBookStorage(db, 'mongodb');

  const localFiles = await listFiles(root);
  let migratedBytes = 0;
  for (const filePath of localFiles) {
    const key = path.relative(root, filePath).split(path.sep).join('/');
    const localBytes = await readFile(filePath);
    let remoteBytes;
    try {
      remoteBytes = await bookStorage.get(key);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }

    if (!remoteBytes || digest(remoteBytes) !== digest(localBytes)) {
      await bookStorage.put(key, localBytes);
      remoteBytes = await bookStorage.get(key);
    }
    if (remoteBytes.length !== localBytes.length || digest(remoteBytes) !== digest(localBytes)) {
      throw new Error(`Migration verification failed for ${key}.`);
    }
    migratedBytes += localBytes.length;
  }

  const total = await db.collection('book_assets.files').aggregate([
    { $group: { _id: null, file_count: { $sum: 1 }, bytes: { $sum: '$length' } } },
  ]).next();
  console.log(`Verified local files in GridFS: ${localFiles.length}`);
  console.log(`Local files checked: ${formatBytes(migratedBytes)}`);
  console.log(`GridFS book assets: ${total?.file_count || 0} files, ${formatBytes(total?.bytes || 0)}`);
  console.log('Local files were kept unchanged as a backup.');
} finally {
  await mongo.close();
}
