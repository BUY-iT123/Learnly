# Learnly API

Express API for the existing Learnly React site. Cloudflare Pages can serve the frontend; Render can run this backend; MongoDB Atlas stores accounts, sessions, books, and purchases.

## Local setup

1. Use Node.js 20 or newer.
2. Copy `.env.example` to `.env`. Add your MongoDB Atlas connection string as `MONGODB_URI`; keep the database name `learnly` or set `MONGODB_DB`.
3. Set `SESSION_SECRET` to a random value at least 32 bytes long. Set your own admin email/password. Add Paystack test credentials when you are ready to test payments.
4. Run `npm install`, then `npm run db:init`, then `npm run dev` in this folder.
5. Run `npm start` in the Learnly frontend folder. Its local proxy sends `/api` requests to `http://localhost:4000`.

The API health check is `GET /health`. Do not share `.env` or database/payment keys.

## Deploy

Create a Render web service from this backend folder. Use `npm install` as the build command and `npm start` as the start command. Add the values from `.env.example` to Render's environment settings. Set `FRONTEND_ORIGIN` to the exact Cloudflare Pages origin. Run `npm run db:init` once with the MongoDB URI set. In Cloudflare Pages set `REACT_APP_API_URL` to the Render service origin, then rebuild the frontend.

Add the Paystack webhook URL `https://YOUR-RENDER-SERVICE/api/payments/webhook` in Paystack. The API checks Paystack's signed webhook and confirms the payment with Paystack before marking it paid.

## What is implemented and what remains

The API supports student signup/login, one active student session per account, salted password/PIN hashes, PIN setup and five-try/15-minute lockout, store/library data, payment initialization and server-side payment confirmation, support destination, separate admin login, admin book listing, paid-purchase listing, and admin-only book upload. Admin book upload stores the original PDF and cover privately, converts PDF pages into private PNG images, and lists the book only after conversion succeeds.

The existing UI is retained. Local assets are stored under `.private-books` (or `BOOK_STORAGE_DIR`), outside the static client and ignored by Git. `LocalBookStorage` is an adapter boundary for moving the same relative object keys to Cloudflare R2 later. Render's local filesystem is ephemeral, so configure R2 before relying on uploaded books in a deployed service. The original PDF has no public URL: `GET /api/books/:id/pdf` sends it as a normal PDF attachment only to a signed-in student with a confirmed purchase. The student can keep that PDF in Downloads and open it offline, but a normal PDF can be copied or shared and is no longer protected by the website's PIN. The encrypted page-image reader endpoints remain unavailable.
