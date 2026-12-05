import 'dotenv/config';
import { MongoClient } from 'mongodb';

if (!process.env.MONGODB_URI) throw new Error('MONGODB_URI is required.');
const client = new MongoClient(process.env.MONGODB_URI);
await client.connect();
const db = client.db(process.env.MONGODB_DB || 'learnly');
try {
  await Promise.all([
    db.collection('users').createIndex({ email: 1 }, { unique: true }),
    db.collection('sessions').createIndex({ token_hash: 1 }, { unique: true }),
    db.collection('sessions').createIndex({ user_id: 1 }, { unique: true, partialFilterExpression: { revoked_at: null } }),
    db.collection('sessions').createIndex({ expires_at: 1 }, { expireAfterSeconds: 0 }),
    db.collection('books').createIndex({ status: 1, created_at: -1 }),
    db.collection('purchases').createIndex({ paystack_reference: 1 }, { unique: true }),
    db.collection('purchases').createIndex({ user_id: 1, book_id: 1, status: 1 }),
    db.collection('admin_sessions').createIndex({ token_hash: 1 }, { unique: true }),
    db.collection('admin_sessions').createIndex({ expires_at: 1 }, { expireAfterSeconds: 0 }),
  ]);
  await db.command({ ping: 1 });
  process.stdout.write(`Learnly MongoDB collections and indexes are ready in ${db.databaseName}.\n`);
} finally { await client.close(); }
