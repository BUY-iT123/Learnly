import 'dotenv/config';
import express from 'express';
import multer from 'multer';
import { MongoClient } from 'mongodb';
import { randomBytes, randomUUID } from 'node:crypto';
import { BookProcessingError, convertPdfToPageImages, validateCoverImage } from './book-processing.mjs';
import { bookStorage, configureBookStorage } from './book-storage.mjs';
import {
  decryptAesGcm, deriveBookStorageKey, derivePinWrapKey, encryptAesGcm,
  hashSecret, hashToken, paystackSignatureValid, pinWrapIterations, randomToken,
  secureTextEqual, verifySecret,
} from './crypto.mjs';

const app = express();
const port = Number(process.env.PORT || 4000);
const frontendOrigin = process.env.FRONTEND_ORIGIN || 'http://localhost:3000';
const production = process.env.NODE_ENV === 'production';
const paymentMode = String(process.env.PAYMENT_MODE || 'transfer').trim().toLowerCase();
if (!['card','transfer'].includes(paymentMode)) throw new Error('PAYMENT_MODE must be either card or transfer.');
if (!process.env.MONGODB_URI) throw new Error('MONGODB_URI is required. Create a MongoDB Atlas database and add its connection string to the backend environment.');
if (!process.env.SESSION_SECRET || Buffer.byteLength(process.env.SESSION_SECRET) < 32) throw new Error('SESSION_SECRET must contain at least 32 bytes.');

const mongo = new MongoClient(process.env.MONGODB_URI, { serverSelectionTimeoutMS: 10000 });
await mongo.connect();
const db = mongo.db(process.env.MONGODB_DB || 'learnly');
await configureBookStorage(db);
const users = db.collection('users');
const sessions = db.collection('sessions');
const books = db.collection('books');
const purchases = db.collection('purchases');
const adminSessions = db.collection('admin_sessions');
const dailyNewDeviceLogins = db.collection('daily_new_device_logins');
const securityEvents = db.collection('security_events');
const maxPdfBytes = 100 * 1024 * 1024;
const maxCoverBytes = 5 * 1024 * 1024;
const bookUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: maxPdfBytes, files: 2, fields: 4, fieldSize: 5000 },
}).fields([{ name: 'cover', maxCount: 1 }, { name: 'book_pdf', maxCount: 1 }]);
await Promise.all([
  users.createIndex({ email: 1 }, { unique: true }),
  sessions.createIndex({ token_hash: 1 }, { unique: true }),
  sessions.createIndex({ user_id: 1 }, { unique: true, partialFilterExpression: { revoked_at: null } }),
  sessions.createIndex({ expires_at: 1 }, { expireAfterSeconds: 0 }),
  books.createIndex({ status: 1, created_at: -1 }),
  books.createIndex({ _id: 1, status: 1 }),
  purchases.createIndex({ paystack_reference: 1 }, { unique: true }),
  purchases.createIndex({ user_id: 1, book_id: 1, status: 1 }),
  adminSessions.createIndex({ token_hash: 1 }, { unique: true }),
  adminSessions.createIndex({ expires_at: 1 }, { expireAfterSeconds: 0 }),
  dailyNewDeviceLogins.createIndex({ user_id:1, day_key:1 }, { unique:true }),
  securityEvents.createIndex({ created_at:-1 }),
]);

const bookStorageKey = deriveBookStorageKey(process.env.SESSION_SECRET);
async function cleanLegacyPageCopies(book) {
  for (const key of book.legacy_page_keys || []) await bookStorage.remove(key);
  if (book.legacy_page_keys?.length) await books.updateOne({ _id:book._id }, { $unset:{ legacy_page_keys:'' } });
}
async function migrateLegacyBookPages() {
  const legacyBooks = await books.find({ status:'published', encryption_version:{ $ne:1 } }).toArray();
  for (const book of legacyBooks) {
    const bookKey = randomBytes(32);
    const encryptedKeys = [];
    const originalKeys = (book.pages || []).map(page => page.object_key).filter(Boolean);
    let committed = false;
    try {
      const pages = [];
      for (const page of book.pages || []) {
        const encryptedKey = `books/${book._id}/encrypted-pages/${String(page.page_number).padStart(6,'0')}.bin`;
        const plaintext = await bookStorage.get(page.object_key);
        await bookStorage.put(encryptedKey, encryptAesGcm(plaintext, bookKey));
        encryptedKeys.push(encryptedKey);
        pages.push({ ...page, object_key:encryptedKey, content_type:'application/octet-stream', encrypted:true });
      }
      const wrappedBookKey = encryptAesGcm(bookKey, bookStorageKey).toString('base64');
      await books.updateOne({ _id:book._id, encryption_version:{ $ne:1 } }, { $set:{ pages, book_key_wrapped:wrappedBookKey, encryption_version:1, legacy_page_keys:originalKeys } });
      committed = true;
      await cleanLegacyPageCopies({ ...book, legacy_page_keys:originalKeys });
      console.log(`Encrypted legacy page images for book ${book._id}`);
    } catch (error) {
      if (!committed) for (const key of encryptedKeys) await bookStorage.remove(key).catch(() => {});
      throw error;
    }
  }
  const booksWithLegacyFiles = await books.find({ status:'published', legacy_page_keys:{ $exists:true, $ne:[] } }).toArray();
  for (const book of booksWithLegacyFiles) await cleanLegacyPageCopies(book);
}
await migrateLegacyBookPages();

async function migrateLegacySourcePdfs() {
  const legacyBooks = await books.find({ status:'published', source_pdf_key:{ $type:'string' }, source_pdf_encrypted:{ $ne:true } }).toArray();
  for (const book of legacyBooks) {
    const encryptedKey = `books/${book._id}/source/original-encrypted.pdf`;
    let committed = false;
    try {
      const original = await bookStorage.get(book.source_pdf_key);
      const bookKey = decryptAesGcm(Buffer.from(book.book_key_wrapped,'base64'),bookStorageKey);
      await bookStorage.put(encryptedKey,encryptAesGcm(original,bookKey));
      const result = await books.updateOne({ _id:book._id, source_pdf_encrypted:{ $ne:true } },{ $set:{ source_pdf_key:encryptedKey,source_pdf_encrypted:true } });
      committed = result.modifiedCount === 1;
      if (committed) {
        await bookStorage.remove(book.source_pdf_key);
        console.log(`Encrypted original PDF for book ${book._id}`);
      } else await bookStorage.remove(encryptedKey);
    } catch (error) {
      if (!committed) await bookStorage.remove(encryptedKey).catch(() => {});
      console.error(`Could not migrate original PDF for book ${book._id}:`,error?.message || error);
    }
  }
}
await migrateLegacySourcePdfs();

app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use((req, res, next) => {
  const origin = req.get('origin');
  if (origin && origin === frontendOrigin) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Device-Id');
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,OPTIONS');
    res.setHeader('Vary', 'Origin');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});
app.post('/api/payments/webhook', express.raw({ type: 'application/json', limit: '1mb' }), paystackWebhook);
app.use(express.json({ limit: '1mb' }));

function fail(res, status, error, message, extra = {}) { return res.status(status).json({ error, message, ...extra }); }
function cookies(req) {
  const result = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const index = part.indexOf('=');
    if (index < 1) continue;
    try { result[part.slice(0, index).trim()] = decodeURIComponent(part.slice(index + 1).trim()); } catch { /* Ignore malformed cookies. */ }
  }
  return result;
}
function setCookie(res, name, value) {
  const parts = [`${name}=${encodeURIComponent(value)}`, 'Path=/', 'HttpOnly', 'Max-Age=2592000', production ? 'SameSite=None' : 'SameSite=Lax'];
  if (production) parts.push('Secure');
  res.append('Set-Cookie', parts.join('; '));
}
function clearCookie(res, name) {
  const parts = [`${name}=`, 'Path=/', 'HttpOnly', 'Max-Age=0', production ? 'SameSite=None' : 'SameSite=Lax'];
  if (production) parts.push('Secure');
  res.append('Set-Cookie', parts.join('; '));
}
function validEmail(value) { return /^\S+@\S+\.\S+$/.test(String(value || '').trim()); }
function validPhone(value) { return /^\+?\d{10,14}$/.test(String(value || '').trim()); }
function studentView(user) { return { id: user._id, full_name: user.full_name, email: user.email, phone: user.phone }; }
function bookView(book) { return { id: book._id, title: book.title, author: book.author, description: book.description || '', price_kobo: book.price_kobo, cover_url: `/api/books/${encodeURIComponent(book._id)}/cover`, page_count: book.page_count || 0 }; }
function adminBookView(book) { return { ...bookView(book), cover_url: `/api/admin/books/${encodeURIComponent(book._id)}/cover`, status: book.status, created_at: book.created_at }; }

async function studentAuth(req, res, next) {
  try {
    const token = cookies(req).learnly_session;
    const tokenHash = token && hashToken(token);
    const session = tokenHash && await sessions.findOne({ token_hash:tokenHash, revoked_at:null, expires_at:{ $gt:new Date() } });
    if (!session) {
      const ended = tokenHash && await sessions.findOne({ token_hash:tokenHash },{ projection:{ revoked_reason:1 } });
      if (ended?.revoked_reason === 'replaced') return fail(res,401,'SESSION_REPLACED','You were logged out because your account was opened on another phone.');
      return fail(res, 401, 'NOT_AUTHENTICATED', 'Email or password is wrong.');
    }
    const user = await users.findOne({ _id: session.user_id });
    if (!user) return fail(res, 401, 'SESSION_EXPIRED', 'Check your connection and try again.');
    req.user = user; req.studentSession = session;
    await sessions.updateOne({ _id: session._id }, { $set: { last_seen: new Date() } });
    next();
  } catch (error) { next(error); }
}
async function adminAuth(req, res, next) {
  try {
    const token = cookies(req).learnly_admin;
    const session = token && await adminSessions.findOne({ token_hash: hashToken(token), revoked_at: null, expires_at: { $gt: new Date() } });
    if (!session) return fail(res, 403, 'ADMIN_ONLY', 'Email or password is wrong.');
    req.adminSession = session;
    await adminSessions.updateOne({ _id: session._id }, { $set: { last_seen: new Date() } });
    next();
  } catch (error) { next(error); }
}
function requireApp(req, res, next) {
  if (!/\bMyBooksApp\b/i.test(req.get('user-agent') || '')) return fail(res, 403, 'APP_ONLY', 'Open this book in the Learnly app.');
  next();
}
async function startStudentSession(userId, deviceId, { countNewDevice = false } = {}) {
  const token = randomToken();
  const now = new Date();
  const normalizedDeviceId = String(deviceId || randomUUID()).slice(0,128);
  const activeSession = await sessions.findOne({ user_id:userId, revoked_at:null },{ sort:{ created_at:-1 }, projection:{ device_id:1 } });
  const account = await users.findOne({ _id:userId },{ projection:{ last_login_device_id:1,email:1,full_name:1,phone:1 } });
  const previousDeviceId = activeSession?.device_id || account?.last_login_device_id;
  const isNewDevice = Boolean(previousDeviceId && previousDeviceId !== normalizedDeviceId);
  if (countNewDevice && isNewDevice) {
    const dayKey = now.toISOString().slice(0,10);
    const filter = { user_id:userId, day_key:dayKey };
    try {
      await dailyNewDeviceLogins.updateOne(filter,{ $inc:{ count:1 },$setOnInsert:{ _id:randomUUID(),user_id:userId,day_key:dayKey,created_at:now } },{ upsert:true });
    } catch(error) {
      if (error.code !== 11000) throw error;
      await dailyNewDeviceLogins.updateOne(filter,{ $inc:{ count:1 } });
    }
    const counter = await dailyNewDeviceLogins.findOne(filter);
    if (Number(counter?.count || 0) > 3) {
      await securityEvents.insertOne({
        _id:randomUUID(),event_type:'NEW_DEVICE_LOGIN_LIMIT_EXCEEDED',user_id:userId,
        email:account?.email || null,full_name:account?.full_name || null,phone:account?.phone || null,
        day_key:dayKey,attempt_count:Number(counter.count),
        device_id:normalizedDeviceId,created_at:now,
      });
      return null;
    }
  }
  await sessions.updateOne({ user_id: userId, revoked_at: null }, { $set: { revoked_at: now, revoked_reason: 'replaced' } });
  await sessions.insertOne({ _id: randomUUID(), user_id: userId, token_hash: hashToken(token), device_id: normalizedDeviceId, created_at: now, last_seen: now, expires_at: new Date(now.getTime() + 30 * 86400000), pin_verified_at: null, revoked_at: null });
  await users.updateOne({ _id:userId },{ $set:{ last_login_device_id:normalizedDeviceId,last_login_at:now } });
  return token;
}

app.get('/health', async (_req, res, next) => {
  try { await db.command({ ping: 1 }); res.json({ ok: true, database: 'mongodb' }); } catch (error) { next(error); }
});
app.post('/api/auth/signup', async (req, res, next) => {
  try {
    const full_name = String(req.body.full_name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const phone = String(req.body.phone || '').trim();
    const password = String(req.body.password || '');
    if (!full_name) return fail(res,400,'INVALID_NAME','Enter your full name.');
    if (!validEmail(email)) return fail(res,400,'INVALID_EMAIL','Enter a valid email address.');
    if (!validPhone(phone)) return fail(res,400,'INVALID_PHONE','Enter a valid phone number.');
    if (password.length < 6) return fail(res,400,'INVALID_PASSWORD','Password must be at least 6 characters.');
    const secret = await hashSecret(password);
    const user = { _id: randomUUID(), full_name, email, phone, password_salt: secret.salt, password_hash: secret.hash, pin_salt: null, pin_hash: null, pin_failed_attempts: 0, pin_locked_until: null, created_at: new Date() };
    await users.insertOne(user);
    setCookie(res, 'learnly_session', await startStudentSession(user._id, req.get('x-device-id') || randomUUID()));
    res.status(201).json({ user: studentView(user), has_pin: false });
  } catch (error) { if (error.code === 11000) return fail(res,409,'EMAIL_EXISTS','This email already has an account. Please log in instead.'); next(error); }
});
app.post('/api/auth/login', async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const user = await users.findOne({ email });
    if (!user || !(await verifySecret(password, user.password_salt, user.password_hash))) return fail(res,401,'INVALID_LOGIN','Email or password is wrong.');
    const token = await startStudentSession(user._id,req.get('x-device-id') || randomUUID(),{ countNewDevice:true });
    if (!token) return fail(res,429,'NEW_DEVICE_LOGIN_LIMIT','This account has reached the limit of 3 new-phone logins today. Try again tomorrow.');
    setCookie(res, 'learnly_session', token);
    res.json({ user: studentView(user), has_pin: Boolean(user.pin_hash) });
  } catch (error) { next(error); }
});
app.get('/api/auth/session', studentAuth, (req,res) => res.json({ user: studentView(req.user), has_pin: Boolean(req.user.pin_hash) }));
app.post('/api/auth/logout', studentAuth, async (req,res,next) => {
  try { await sessions.updateOne({ _id:req.studentSession._id }, { $set:{ revoked_at:new Date(), revoked_reason:'logout' } }); clearCookie(res,'learnly_session'); res.status(204).end(); }
  catch (error) { next(error); }
});

app.get('/api/books', studentAuth, async (_req,res,next) => {
  try { const list = await books.find({ status:'published' }).sort({ created_at:-1 }).toArray(); res.json({ books:list.map(bookView) }); }
  catch (error) { next(error); }
});
app.get('/api/books/:id/cover', studentAuth, async (req,res,next) => {
  try {
    const book = await books.findOne({ _id:String(req.params.id), status:'published' }, { projection:{ cover_key:1, cover_type:1 } });
    if (!book) return fail(res,404,'BOOK_NOT_FOUND','No books yet.');
    const image = await bookStorage.get(book.cover_key);
    res.set({ 'Content-Type':book.cover_type, 'Content-Disposition':'inline', 'Cache-Control':'private, no-store', 'X-Content-Type-Options':'nosniff' });
    res.send(image);
  } catch (error) { if (error.code === 'ENOENT') return fail(res,404,'COVER_NOT_FOUND','No books yet.'); next(error); }
});
app.get('/api/purchases', studentAuth, async (req,res,next) => {
  try {
    const list = await purchases.find({ user_id:req.user._id, status:'paid' }).sort({ paid_at:-1 }).toArray();
    const bookIds = [...new Set(list.map(item => item.book_id))];
    const bookList = await books.find({ _id:{ $in:bookIds }, status:'published' }).toArray();
    const byId = new Map(bookList.map(item => [item._id,item]));
    res.json({ purchases:list.filter(item => byId.has(item.book_id)).map(item => ({ id:item._id, book_id:item.book_id, status:item.status, downloaded_at:item.downloaded_at || null, book:bookView(byId.get(item.book_id)) })) });
  } catch (error) { next(error); }
});

app.put('/api/pin', studentAuth, async (req,res,next) => {
  try {
    const pin = String(req.body.pin || '');
    if (!/^\d{4}$/.test(pin)) return fail(res,400,'INVALID_PIN','PIN must be 4 digits.');
    if (req.user.pin_hash) return fail(res,409,'PIN_EXISTS','Contact support and we will help you reset your PIN.');
    const secret = await hashSecret(pin);
    const result = await users.updateOne({ _id:req.user._id, pin_hash:null }, { $set:{ pin_salt:secret.salt, pin_hash:secret.hash, pin_failed_attempts:0, pin_locked_until:null } });
    if (!result.modifiedCount) return fail(res,409,'PIN_EXISTS','Contact support and we will help you reset your PIN.');
    res.status(204).end();
  } catch (error) { next(error); }
});
app.post('/api/pin/verify', studentAuth, async (req,res,next) => {
  try {
    const pin = String(req.body.pin || '');
    if (!/^\d{4}$/.test(pin)) return fail(res,400,'INVALID_PIN','Wrong PIN. 5 tries left.',{tries_left:5});
    const user = await users.findOne({ _id:req.user._id });
    if (user.pin_locked_until && user.pin_locked_until > new Date()) return fail(res,429,'PIN_LOCKED','Too many tries. Try again in 15 minutes.',{tries_left:0,locked_until:user.pin_locked_until});
    const owns = await purchases.findOne({ user_id:user._id, book_id:String(req.body.book_id || ''), status:'paid' });
    if (!owns) return fail(res,403,'BOOK_NOT_OWNED','You have not bought this book yet.');
    if (!user.pin_hash) return fail(res,409,'PIN_NOT_SET','Create your PIN.');
    if (!(await verifySecret(pin,user.pin_salt,user.pin_hash))) {
      const failed = Number(user.pin_failed_attempts || 0) + 1;
      const locked = failed >= 5;
      await users.updateOne({ _id:user._id }, { $set:{ pin_failed_attempts:locked ? 0 : failed, pin_locked_until:locked ? new Date(Date.now()+15*60000) : null } });
      const left = locked ? 0 : 5 - failed;
      return fail(res,locked ? 429 : 401,locked ? 'PIN_LOCKED' : 'WRONG_PIN',locked ? 'Too many tries. Try again in 15 minutes.' : `Wrong PIN. ${left} tries left.`,{tries_left:left});
    }
    await Promise.all([
      users.updateOne({ _id:user._id }, { $set:{ pin_failed_attempts:0, pin_locked_until:null } }),
      sessions.updateOne({ _id:req.studentSession._id }, { $set:{ pin_verified_at:new Date() } }),
    ]);
    res.status(204).end();
  } catch (error) { next(error); }
});
app.get('/api/config/support', (_req,res) => res.json({ url:process.env.SUPPORT_CONTACT_URL || '' }));

app.post('/api/books/:id/unlock',studentAuth,async(req,res,next)=>{
  try {
    const pin=String(req.body?.pin || '');
    const user=await users.findOne({ _id:req.user._id });
    if(!/^\d{4}$/.test(pin))return fail(res,400,'INVALID_PIN','Wrong PIN. 5 tries left.',{tries_left:5});
    if(user.pin_locked_until && user.pin_locked_until>new Date())return fail(res,429,'PIN_LOCKED','Too many tries. Try again in 15 minutes.',{tries_left:0,locked_until:user.pin_locked_until});
    const book=await books.findOne({ _id:String(req.params.id), status:'published', encryption_version:1 });
    if(!book)return fail(res,404,'BOOK_NOT_FOUND','This protected book is not available yet.');
    const owns=await purchases.findOne({ user_id:user._id, book_id:book._id, status:'paid' });
    if(!owns)return fail(res,403,'BOOK_NOT_OWNED','You have not bought this book yet.');
    if(!user.pin_hash)return fail(res,409,'PIN_NOT_SET','Create your PIN.');
    if(!(await verifySecret(pin,user.pin_salt,user.pin_hash))){
      const failed=Number(user.pin_failed_attempts || 0)+1, locked=failed>=5;
      await users.updateOne({ _id:user._id },{ $set:{ pin_failed_attempts:locked?0:failed,pin_locked_until:locked?new Date(Date.now()+15*60000):null } });
      const left=locked?0:5-failed;
      return fail(res,locked?429:401,locked?'PIN_LOCKED':'WRONG_PIN',locked?'Too many tries. Try again in 15 minutes.':`Wrong PIN. ${left} tries left.`,{tries_left:left});
    }
    const bookKey=decryptAesGcm(Buffer.from(book.book_key_wrapped,'base64'),bookStorageKey);
    const pinWrapKey=await derivePinWrapKey(pin,user.pin_salt);
    const wrappedBookKey=encryptAesGcm(bookKey,pinWrapKey);
    const serverNow=new Date();
    const offlineExpiresAt=new Date(serverNow.getTime()+7*24*60*60*1000);
    await Promise.all([
      users.updateOne({ _id:user._id },{ $set:{ pin_failed_attempts:0,pin_locked_until:null } }),
      sessions.updateOne({ _id:req.studentSession._id },{ $set:{ pin_verified_at:serverNow } }),
    ]);
    res.set('Cache-Control','private, no-store');
    res.json({ wrapped_book_key:wrappedBookKey.toString('base64'),pin_salt:user.pin_salt,pin_wrap_iterations:pinWrapIterations,server_now:serverNow,offline_expires_at:offlineExpiresAt });
  } catch(error){next(error);}
});

app.post('/api/payments/initialize', studentAuth, async (req,res,next) => {
  try {
    const book = await books.findOne({ _id:String(req.body.book_id || ''), status:'published' });
    if (!book) return fail(res,404,'BOOK_NOT_FOUND','No books yet.');
    if (await purchases.findOne({ user_id:req.user._id, book_id:book._id, status:'paid' })) return fail(res,409,'ALREADY_PURCHASED','Open in My Books.');
    if (paymentMode === 'card') {
      const testSecret = String(process.env.PAYSTACK_SECRET_KEY || '');
      if (!testSecret.startsWith('sk_test_')) return fail(res,503,'PAYSTACK_TEST_KEY_REQUIRED','Card testing requires a Paystack test secret key (sk_test_...).');
      if (!String(process.env.PAYSTACK_WEBHOOK_SECRET || '').trim()) return fail(res,503,'PAYSTACK_WEBHOOK_SECRET_REQUIRED','Set PAYSTACK_WEBHOOK_SECRET in the backend environment before testing card payments.');
      const now = new Date();
      const existing = await purchases.findOne({
        user_id:req.user._id,book_id:book._id,status:'pending',payment_channel:'card',
        created_at:{ $gt:new Date(now.getTime()-20*60*1000) },authorization_url:{ $type:'string' },
      },{ sort:{ created_at:-1 } });
      if(existing)return res.json({ mode:'card',reference:existing.paystack_reference,authorization_url:existing.authorization_url,status:existing.status,book:bookView(book) });

      const reference = `learnly-${randomUUID().replaceAll('-','')}`;
      const purchaseId = randomUUID();
      await purchases.insertOne({
        _id:purchaseId,user_id:req.user._id,book_id:book._id,paystack_reference:reference,
        amount_kobo:book.price_kobo,payment_channel:'card',status:'pending',created_at:now,
        expires_at:null,paid_at:null,downloaded_at:null,
      });
      const callbackUrl = new URL('/',frontendOrigin);
      callbackUrl.searchParams.set('reference',reference);
      callbackUrl.searchParams.set('payment_mode','card');
      let response;
      try {
        response = await fetch('https://api.paystack.co/transaction/initialize',{
          method:'POST',headers:{ Authorization:`Bearer ${testSecret}`,'Content-Type':'application/json' },
          body:JSON.stringify({
            email:req.user.email,amount:String(book.price_kobo),currency:'NGN',reference,
            callback_url:callbackUrl.toString(),channels:['card'],
            metadata:{ user_id:req.user._id,book_id:book._id,purchase_id:purchaseId },
          }),
        });
      } catch(error) {
        await purchases.updateOne({ _id:purchaseId,status:'pending' },{ $set:{ status:'failed',failure_code:'PAYSTACK_UNREACHABLE' } });
        throw error;
      }
      const data=await response.json().catch(()=>({}));
      const checkout=data.data;
      if(!response.ok||!data.status||!checkout?.authorization_url||checkout.reference!==reference){
        await purchases.updateOne({ _id:purchaseId,status:'pending' },{ $set:{ status:'failed',failure_code:'PAYSTACK_CARD_CHECKOUT_FAILED' } });
        return fail(res,502,'PAYSTACK_CARD_CHECKOUT_FAILED',data.message||'Paystack card checkout is not available right now. Try again.');
      }
      await purchases.updateOne({ _id:purchaseId,status:'pending' },{ $set:{ authorization_url:checkout.authorization_url } });
      return res.json({ mode:'card',reference,status:'pending',authorization_url:checkout.authorization_url,book:bookView(book) });
    }
    if (!process.env.PAYSTACK_SECRET_KEY) return fail(res,503,'PAYMENTS_NOT_CONFIGURED','Payment is not set up yet.');

    const now = new Date();
    const existing = await purchases.findOne({
      user_id:req.user._id, book_id:book._id, status:'pending', expires_at:{ $gt:now },
      transfer_account_number:{ $type:'string' },
    }, { sort:{ created_at:-1 } });
    if (existing) return res.json({
      purchase_id:existing.paystack_reference, reference:existing.paystack_reference,
      status:existing.status, book:bookView(book), transfer:existing.transfer,
      expires_at:existing.expires_at, server_now:new Date(),
    });

    // Paystack references may contain letters, numbers, hyphens, periods and equals signs.
    const reference = `learnly-${randomUUID().replaceAll('-','')}`;
    const expiresAt = new Date(now.getTime()+20*60*1000);
    const purchaseId = randomUUID();
    await purchases.insertOne({
      _id:purchaseId, user_id:req.user._id, book_id:book._id,
      paystack_reference:reference, amount_kobo:book.price_kobo,
      payment_channel:'bank_transfer', status:'pending', created_at:now,
      expires_at:expiresAt, paid_at:null, downloaded_at:null,
    });

    let response;
    try {
      response = await fetch('https://api.paystack.co/charge', {
        method:'POST',
        headers:{ Authorization:`Bearer ${process.env.PAYSTACK_SECRET_KEY}`, 'Content-Type':'application/json' },
        body:JSON.stringify({
          email:req.user.email, amount:String(book.price_kobo), reference,
          metadata:{ user_id:req.user._id, book_id:book._id, purchase_id:purchaseId },
          bank_transfer:{ account_expires_at:expiresAt.toISOString() },
        }),
      });
    } catch (error) {
      await purchases.updateOne({ _id:purchaseId, status:'pending' }, { $set:{ status:'failed', failure_code:'PAYSTACK_UNREACHABLE' } });
      throw error;
    }
    const data = await response.json().catch(()=>({}));
    const transfer = data.data;
    if (!response.ok || !data.status || !transfer?.account_number || !transfer?.account_name || !transfer?.bank?.name || transfer?.status !== 'pending_bank_transfer') {
      await purchases.updateOne({ _id:purchaseId, status:'pending' }, { $set:{ status:'failed', failure_code:'BANK_TRANSFER_NOT_AVAILABLE' } });
      return fail(res,502,'BANK_TRANSFER_NOT_AVAILABLE',data.message || 'Bank transfer is not available right now. Try again.');
    }

    const paystackExpiry = transfer.account_expires_at ? new Date(transfer.account_expires_at) : expiresAt;
    const finalExpiry = Number.isNaN(paystackExpiry.getTime()) ? expiresAt : new Date(Math.min(paystackExpiry.getTime(), expiresAt.getTime()));
    const account = {
      account_name:String(transfer.account_name),
      account_number:String(transfer.account_number),
      bank_name:String(transfer.bank.name),
    };
    await purchases.updateOne({ _id:purchaseId, status:'pending' }, { $set:{ transfer:account, transfer_account_number:account.account_number, expires_at:finalExpiry } });
    res.json({ purchase_id:reference, reference, status:'pending', book:bookView(book), transfer:account, expires_at:finalExpiry, server_now:new Date() });
  } catch (error) { next(error); }
});
async function verifyPaystack(reference) {
  if (!process.env.PAYSTACK_SECRET_KEY) return null;
  const response = await fetch(`https://api.paystack.co/transaction/verify/${encodeURIComponent(reference)}`,{ headers:{ Authorization:`Bearer ${process.env.PAYSTACK_SECRET_KEY}` } });
  const data = await response.json();
  if (!response.ok || !data.status || data.data?.status !== 'success' || data.data?.currency !== 'NGN' || data.data?.reference !== reference) return null;
  return { amount:Number(data.data.amount), currency:data.data.currency, reference:data.data.reference, paid_at:data.data.paid_at || null };
}
app.get('/api/payments/:reference', studentAuth, async (req,res,next) => {
  try {
    const purchase = await purchases.findOne({ paystack_reference:String(req.params.reference), user_id:req.user._id });
    if (!purchase) return fail(res,404,'PURCHASE_NOT_FOUND','Payment did not go through. Try again.');
    // The browser only reads server state; the signed webhook is the sole path
    // that changes an attempt to paid.
    const book = await books.findOne({ _id:purchase.book_id });
    const serverNow = new Date();
    const status = purchase.status === 'pending' && purchase.expires_at && purchase.expires_at <= serverNow ? 'expired' : purchase.status;
    res.json({ status, purchase_id:purchase._id, payment_channel:purchase.payment_channel || 'bank_transfer', book:bookView(book || {}), transfer:purchase.transfer || null, expires_at:purchase.expires_at || null, server_now:serverNow });
  } catch (error) { next(error); }
});
async function paystackWebhook(req,res,next) {
  try {
    const signature = req.get('paystack-signature') || req.get('x-paystack-signature') || '';
    if (!paystackSignatureValid(req.body,signature,process.env.PAYSTACK_SECRET_KEY,process.env.PAYSTACK_WEBHOOK_SECRET)) return res.sendStatus(401);
    const event = JSON.parse(req.body.toString('utf8'));
    if (!event.data?.reference) return res.sendStatus(200);
    const reference = String(event.data.reference);
    if (event.event === 'charge.failed' || event.event === 'bank.transfer.rejected') {
      const amount = Number(event.data.amount);
      if (event.data.currency === 'NGN' && Number.isSafeInteger(amount)) {
        await purchases.updateOne({ paystack_reference:reference, status:'pending', amount_kobo:amount }, { $set:{ status:'failed', failed_at:new Date() } });
      }
      return res.sendStatus(200);
    }
    if (event.event !== 'charge.success') return res.sendStatus(200);
    const verified = await verifyPaystack(reference);
    if (!verified) return res.sendStatus(200);
    const purchase = await purchases.findOne({ paystack_reference:reference, status:{ $in:['pending','expired'] }, amount_kobo:verified.amount });
    if (!purchase) return res.sendStatus(200);
    const paidAt = verified.paid_at ? new Date(verified.paid_at) : new Date(event.data.paid_at || Date.now());
    if (purchase.expires_at && paidAt > purchase.expires_at) {
      await purchases.updateOne({ _id:purchase._id, status:{ $in:['pending','expired'] } }, { $set:{ status:'review', paid_at:paidAt, late_payment:true } });
      return res.sendStatus(200);
    }
    await purchases.updateOne({ _id:purchase._id, status:{ $in:['pending','expired'] } }, { $set:{ status:'paid', paid_at:paidAt } });
    res.sendStatus(200);
  } catch (error) { next(error); }
}

app.post('/api/admin/auth/login', async (req,res,next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const adminEmail = String(process.env.ADMIN_EMAIL || '').trim().toLowerCase();
    const adminPassword = String(process.env.ADMIN_PASSWORD || '');
    if (!adminEmail || !adminPassword || email !== adminEmail || !secureTextEqual(password,adminPassword)) return fail(res,401,'ADMIN_LOGIN_FAILED','Email or password is wrong.');
    const token = randomToken(); const now = new Date();
    await adminSessions.updateMany({ revoked_at:null },{ $set:{ revoked_at:now } });
    await adminSessions.insertOne({ _id:randomUUID(), token_hash:hashToken(token), created_at:now, last_seen:now, expires_at:new Date(now.getTime()+12*3600000), revoked_at:null });
    setCookie(res,'learnly_admin',token); res.json({ admin:{ email:adminEmail } });
  } catch (error) { next(error); }
});
app.get('/api/admin/session',adminAuth,(_req,res)=>res.json({admin:true}));
app.post('/api/admin/auth/logout',adminAuth,async(req,res,next)=>{try{await adminSessions.updateOne({_id:req.adminSession._id},{$set:{revoked_at:new Date()}});clearCookie(res,'learnly_admin');res.status(204).end();}catch(error){next(error);}});
app.get('/api/admin/books',adminAuth,async(_req,res,next)=>{try{const list=await books.find({status:{$ne:'deleted'}}).sort({created_at:-1}).toArray();res.json({books:list.map(adminBookView)});}catch(error){next(error);}});
app.get('/api/admin/books/:id/cover',adminAuth,async(req,res,next)=>{
  try {
    const book=await books.findOne({_id:String(req.params.id),status:{$ne:'deleted'}},{projection:{cover_key:1,cover_type:1}});
    if(!book)return fail(res,404,'BOOK_NOT_FOUND','No books yet.');
    const image=await bookStorage.get(book.cover_key);
    res.set({'Content-Type':book.cover_type,'Content-Disposition':'inline','Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff'});
    res.send(image);
  }catch(error){if(error.code==='ENOENT')return fail(res,404,'COVER_NOT_FOUND','No books yet.');next(error);}
});
app.get('/api/admin/buys',adminAuth,async(_req,res,next)=>{
  try {
    const list=await purchases.find({status:'paid'}).sort({paid_at:-1}).toArray();
    const userIds=[...new Set(list.map(item=>item.user_id))], bookIds=[...new Set(list.map(item=>item.book_id))];
    const [userList,bookList]=await Promise.all([users.find({_id:{$in:userIds}}).toArray(),books.find({_id:{$in:bookIds}}).toArray()]);
    const byUser=new Map(userList.map(item=>[item._id,item])), byBook=new Map(bookList.map(item=>[item._id,item]));
    res.json({buys:list.map(item=>({id:item._id,student_name:byUser.get(item.user_id)?.full_name || '',student_phone:byUser.get(item.user_id)?.phone || '',book_title:byBook.get(item.book_id)?.title || '',price_paid_kobo:item.amount_kobo,created_at:item.paid_at || item.created_at}))});
  } catch(error){next(error);}
});
app.post('/api/admin/books',adminAuth,(req,res,next)=>bookUpload(req,res,error=>{
  if(!error)return next();
  if(error instanceof multer.MulterError && error.code==='LIMIT_FILE_SIZE') {
    const message=error.field==='cover'?'Cover picture is too large. Choose an image under 5 MB.':'Book file is too large. Choose a PDF under 100 MB.';
    return fail(res,413,'UPLOAD_TOO_LARGE',message);
  }
  if(error instanceof multer.MulterError)return fail(res,400,'INVALID_UPLOAD','Choose one cover picture and one book PDF.');
  next(error);
}),async(req,res,next)=>{
  const title=String(req.body?.title || '').trim();
  const author=String(req.body?.author || '').trim();
  const description=String(req.body?.description || '').trim();
  const priceNaira=String(req.body?.price_naira || '').trim();
  const coverFile=req.files?.cover?.[0];
  const pdfFile=req.files?.book_pdf?.[0];
  const priceParts=priceNaira.split('.');
  const priceKobo=priceParts.length===2 ? Number(priceParts[0])*100+Number(priceParts[1].padEnd(2,'0')) : Number(priceNaira)*100;

  if(!title)return fail(res,400,'INVALID_TITLE','Enter the title.');
  if(!author)return fail(res,400,'INVALID_AUTHOR','Enter the author.');
  if(!/^\d+(?:\.\d{1,2})?$/.test(priceNaira) || !Number.isSafeInteger(priceKobo) || priceKobo<=0)return fail(res,400,'INVALID_PRICE','Enter the price.');
  if(!coverFile)return fail(res,400,'COVER_REQUIRED','Choose a cover picture.');
  if(!pdfFile)return fail(res,400,'PDF_REQUIRED','Choose the book file.');
  if(title.length>160)return fail(res,400,'INVALID_TITLE','Title must be 160 characters or fewer.');
  if(author.length>120)return fail(res,400,'INVALID_AUTHOR','Author must be 120 characters or fewer.');
  if(description.length>4000)return fail(res,400,'INVALID_DESCRIPTION','Description must be 4,000 characters or fewer.');
  if(coverFile.size>maxCoverBytes)return fail(res,413,'COVER_TOO_LARGE','Cover picture is too large. Choose an image under 5 MB.');
  let coverType;
  try { coverType=await validateCoverImage(coverFile.buffer); }
  catch(error) { if(error instanceof BookProcessingError)return fail(res,400,error.code,error.message); return next(error); }
  if(pdfFile.size>maxPdfBytes)return fail(res,413,'PDF_TOO_LARGE','Book file is too large. Choose a PDF under 100 MB.');
  if(pdfFile.buffer.subarray(0,1024).indexOf(Buffer.from('%PDF-'))<0)return fail(res,400,'INVALID_PDF','Book file must be a valid PDF.');

  const bookId=randomUUID();
  const pdfKey=`books/${bookId}/source/original.pdf`;
  const coverKey=`books/${bookId}/cover.${coverType.extension}`;
  const bookKey=randomBytes(32);
  try {
    await bookStorage.put(pdfKey,encryptAesGcm(pdfFile.buffer,bookKey));
    await bookStorage.put(coverKey,coverFile.buffer);
    const pageRecords=await convertPdfToPageImages(pdfFile.buffer,async({pageNumber,width,height,image})=>{
      const pageKey=`books/${bookId}/encrypted-pages/${String(pageNumber).padStart(6,'0')}.bin`;
      await bookStorage.put(pageKey,encryptAesGcm(image,bookKey));
      return { page_number:pageNumber, object_key:pageKey, content_type:'application/octet-stream', width, height, encrypted:true };
    });
    const now=new Date();
    const book={
      _id:bookId,title,author,description,price_kobo:priceKobo,cover_key:coverKey,cover_type:coverType.mime,
      source_pdf_key:pdfKey,source_pdf_encrypted:true,page_count:pageRecords.length,pages:pageRecords,book_key_wrapped:encryptAesGcm(bookKey,bookStorageKey).toString('base64'),encryption_version:1,status:'published',created_at:now,published_at:now,
    };
    await books.insertOne(book);
    res.status(201).json({book:adminBookView(book)});
  }catch(error){
    await bookStorage.removeBook(bookId).catch(()=>{});
    if(error instanceof BookProcessingError)return fail(res,400,error.code,error.message);
    next(error);
  }
});

app.put('/api/admin/books/:id',adminAuth,(req,res,next)=>bookUpload(req,res,error=>{
  if(!error)return next();
  if(error instanceof multer.MulterError && error.code==='LIMIT_FILE_SIZE') {
    const message=error.field==='cover'?'Cover picture is too large. Choose an image under 5 MB.':'Book file is too large. Choose a PDF under 100 MB.';
    return fail(res,413,'UPLOAD_TOO_LARGE',message);
  }
  if(error instanceof multer.MulterError)return fail(res,400,'INVALID_UPLOAD','Choose one cover picture and one book PDF.');
  next(error);
}),async(req,res,next)=>{
  const bookId=String(req.params.id);
  const book=await books.findOne({_id:bookId,status:{$ne:'deleted'}});
  if(!book)return fail(res,404,'BOOK_NOT_FOUND','This book is not available.');
  const title=String(req.body?.title || '').trim();
  const author=String(req.body?.author || '').trim();
  const description=String(req.body?.description || '').trim();
  const priceNaira=String(req.body?.price_naira || '').trim();
  const coverFile=req.files?.cover?.[0];
  const pdfFile=req.files?.book_pdf?.[0];
  const priceParts=priceNaira.split('.');
  const priceKobo=priceParts.length===2 ? Number(priceParts[0])*100+Number(priceParts[1].padEnd(2,'0')) : Number(priceNaira)*100;
  if(!title)return fail(res,400,'INVALID_TITLE','Enter the title.');
  if(!author)return fail(res,400,'INVALID_AUTHOR','Enter the author.');
  if(!/^\d+(?:\.\d{1,2})?$/.test(priceNaira) || !Number.isSafeInteger(priceKobo) || priceKobo<=0)return fail(res,400,'INVALID_PRICE','Enter the price.');
  if(title.length>160)return fail(res,400,'INVALID_TITLE','Title must be 160 characters or fewer.');
  if(author.length>120)return fail(res,400,'INVALID_AUTHOR','Author must be 120 characters or fewer.');
  if(description.length>4000)return fail(res,400,'INVALID_DESCRIPTION','Description must be 4,000 characters or fewer.');
  if(coverFile && coverFile.size>maxCoverBytes)return fail(res,413,'COVER_TOO_LARGE','Cover picture is too large. Choose an image under 5 MB.');
  if(pdfFile && pdfFile.size>maxPdfBytes)return fail(res,413,'PDF_TOO_LARGE','Book file is too large. Choose a PDF under 100 MB.');
  if(pdfFile && pdfFile.buffer.subarray(0,1024).indexOf(Buffer.from('%PDF-'))<0)return fail(res,400,'INVALID_PDF','Book file must be a valid PDF.');

  let coverType=null;
  if(coverFile) {
    try { coverType=await validateCoverImage(coverFile.buffer); }
    catch(error) { if(error instanceof BookProcessingError)return fail(res,400,error.code,error.message); return next(error); }
  }

  const revisionPrefix=`books/${bookId}/revisions/${randomUUID()}`;
  const createdKeys=[];
  const changes={title,author,description,price_kobo:priceKobo,updated_at:new Date()};
  let committed=false;
  try {
    if(coverFile) {
      const coverKey=`${revisionPrefix}/cover.${coverType.extension}`;
      await bookStorage.put(coverKey,coverFile.buffer); createdKeys.push(coverKey);
      changes.cover_key=coverKey; changes.cover_type=coverType.mime;
    }
    if(pdfFile) {
      const bookKey=randomBytes(32);
      const pdfKey=`${revisionPrefix}/source/original.pdf`;
      await bookStorage.put(pdfKey,encryptAesGcm(pdfFile.buffer,bookKey)); createdKeys.push(pdfKey);
      const pageRecords=await convertPdfToPageImages(pdfFile.buffer,async({pageNumber,width,height,image})=>{
        const pageKey=`${revisionPrefix}/encrypted-pages/${String(pageNumber).padStart(6,'0')}.bin`;
        await bookStorage.put(pageKey,encryptAesGcm(image,bookKey)); createdKeys.push(pageKey);
        return {page_number:pageNumber,object_key:pageKey,content_type:'application/octet-stream',width,height,encrypted:true};
      });
      changes.source_pdf_key=pdfKey; changes.source_pdf_encrypted=true;
      changes.page_count=pageRecords.length; changes.pages=pageRecords;
      changes.book_key_wrapped=encryptAesGcm(bookKey,bookStorageKey).toString('base64');
      changes.encryption_version=1; changes.published_at=new Date();
    }
    const result=await books.updateOne({_id:bookId,status:{$ne:'deleted'}},{$set:changes});
    if(!result.matchedCount)throw Object.assign(new Error('This book is not available.'),{code:'BOOK_NOT_FOUND'});
    committed=true;
  } catch(error) {
    if(!committed)await Promise.all(createdKeys.map(key=>bookStorage.remove(key).catch(()=>{})));
    if(error.code==='BOOK_NOT_FOUND')return fail(res,404,'BOOK_NOT_FOUND','This book is not available.');
    if(error instanceof BookProcessingError)return fail(res,400,error.code,error.message);
    return next(error);
  }

  const obsoleteKeys=[...(coverFile?[book.cover_key]:[]),...(pdfFile?[book.source_pdf_key,...(book.pages||[]).map(page=>page.object_key),...(book.legacy_page_keys||[])]:[])].filter(key=>key && !createdKeys.includes(key));
  await Promise.all(obsoleteKeys.map(key=>bookStorage.remove(key).catch(error=>console.error('Could not remove replaced private book asset:',error.message))));
  res.json({book:adminBookView({...book,...changes})});
});

app.delete('/api/admin/books/:id',adminAuth,async(req,res,next)=>{
  try {
    const bookId=String(req.params.id);
    const result=await books.updateOne({_id:bookId,status:{$ne:'deleted'}},{$set:{status:'deleted',deleted_at:new Date(),updated_at:new Date()}});
    if(!result.matchedCount)return fail(res,404,'BOOK_NOT_FOUND','This book is not available.');
    await bookStorage.removeBook(bookId).catch(error=>console.error('Could not remove deleted private book assets:',error.message));
    res.json({deleted:true});
  } catch(error){next(error);}
});

app.get('/api/books/:id/pdf',studentAuth,async(req,res,next)=>{
  try {
    const book=await books.findOne({ _id:String(req.params.id),status:'published',source_pdf_encrypted:true },{ projection:{ source_pdf_key:1 } });
    if(!book?.source_pdf_key)return fail(res,404,'PDF_SOURCE_NOT_AVAILABLE','This book uses the protected page reader.');
    const owns=await purchases.findOne({ user_id:req.user._id,book_id:book._id,status:'paid' });
    if(!owns)return fail(res,403,'BOOK_NOT_OWNED','You have not bought this book yet.');
    if(!req.studentSession.pin_verified_at)return fail(res,403,'PIN_REQUIRED','Enter your PIN.');
    const encryptedPdf=await bookStorage.get(book.source_pdf_key);
    res.set({'Content-Type':'application/octet-stream','Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'"});
    res.send(encryptedPdf);
  } catch(error){if(error.code==='ENOENT')return fail(res,404,'PDF_SOURCE_NOT_AVAILABLE','This book uses the protected page reader.');next(error);}
});

app.post('/api/books/:id/download',studentAuth,async(req,res,next)=>{
  try {
    if (!/\bMyBooksApp\b/i.test(req.get('user-agent') || '')) return fail(res,403,'APP_ONLY','Open this book in the Learnly app.');
    const owned=await purchases.findOne({user_id:req.user._id,book_id:String(req.params.id),status:'paid'});
    if(!owned)return fail(res,403,'BOOK_NOT_OWNED','Open this book in the Learnly app.');
    return fail(res,503,'BOOK_STORAGE_NOT_CONFIGURED','Book download is not ready yet.');
  } catch(error){next(error);}
});
app.get('/api/books/:id/pages',studentAuth,async(req,res,next)=>{
  try {
    const book=await books.findOne({_id:String(req.params.id),status:'published'},{projection:{pages:1,page_count:1,encryption_version:1}});
    if(!book)return fail(res,404,'BOOK_NOT_FOUND','No books yet.');
    if(book.encryption_version!==1)return fail(res,503,'BOOK_ENCRYPTION_PENDING','This book is being prepared. Try again shortly.');
    const owns=await purchases.findOne({user_id:req.user._id,book_id:book._id,status:'paid'});
    if(!owns)return fail(res,403,'BOOK_NOT_OWNED','You have not bought this book yet.');
    if(!req.studentSession.pin_verified_at)return fail(res,403,'PIN_REQUIRED','Enter your PIN.');
    res.set({'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff'});
    res.json({pages:(book.pages||[]).map(page=>({page_number:page.page_number,width:page.width,height:page.height,url:`/api/books/${encodeURIComponent(book._id)}/pages/${page.page_number}`})),page_count:book.page_count||0});
  } catch(error){next(error);}
});
app.get('/api/books/:id/pages/:pageNumber',studentAuth,async(req,res,next)=>{
  try {
    const book=await books.findOne({_id:String(req.params.id),status:'published'},{projection:{pages:1,encryption_version:1}});
    if(!book)return fail(res,404,'BOOK_NOT_FOUND','No books yet.');
    if(book.encryption_version!==1)return fail(res,503,'BOOK_ENCRYPTION_PENDING','This book is being prepared. Try again shortly.');
    const owns=await purchases.findOne({user_id:req.user._id,book_id:book._id,status:'paid'});
    if(!owns)return fail(res,403,'BOOK_NOT_OWNED','You have not bought this book yet.');
    if(!req.studentSession.pin_verified_at)return fail(res,403,'PIN_REQUIRED','Enter your PIN.');
    const page=book.pages?.find(item=>item.page_number===Number(req.params.pageNumber));
    if(!page?.object_key)return fail(res,404,'PAGE_NOT_FOUND','This page is not available.');
    const image=await bookStorage.get(page.object_key);
    res.set({'Content-Type':'application/octet-stream','Content-Disposition':'attachment','Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff'});
    res.send(image);
  } catch(error){if(error.code==='ENOENT')return fail(res,404,'PAGE_NOT_FOUND','This page is not available.');next(error);}
});

app.use((error,_req,res,_next)=>{
  console.error('Learnly API error:',error?.message || 'Unknown error');
  if(res.headersSent)return;
  res.status(500).json({error:'INTERNAL_ERROR',message:'Something went wrong. Try again.'});
});
const server=app.listen(port,'0.0.0.0',()=>console.log(`Learnly MongoDB API listening on ${port}`));
async function shutdown(){server.close();await mongo.close();process.exit(0);}
process.on('SIGTERM',shutdown);process.on('SIGINT',shutdown);
