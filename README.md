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

Create a Render web service from this backend folder. Use `npm install` as the build command and `npm start` as the start command. Add the values from `.env.example` to Render's environment settings and set `STORAGE_MODE=mongodb`. Set `FRONTEND_ORIGIN` to the exact Cloudflare Pages origin. Run `npm run db:init` once with the MongoDB URI set. In Cloudflare Pages set `REACT_APP_API_URL` to the Render service origin, then rebuild the frontend.

Add the Paystack webhook URL `https://YOUR-RENDER-SERVICE/api/payments/webhook` in Paystack. The API checks Paystack's signed webhook and confirms the payment with Paystack before marking it paid.

## What is implemented and what remains

The API supports student signup/login, one active student session per account, salted password/PIN hashes, PIN setup and five-try/15-minute lockout, store/library data, payment initialization and server-side payment confirmation, support destination, separate admin login, admin book listing, paid-purchase listing, and admin-only book upload. Admin book upload stores the original PDF and cover privately, converts PDF pages into private PNG images, and lists the book only after conversion succeeds.

If PDF conversion fails, the browser still receives a generic error; the server log records the failing conversion stage and the underlying renderer error without logging the PDF contents.

Book assets are private and use the same relative storage keys with either the local adapter (`STORAGE_MODE=local`) or MongoDB GridFS (`STORAGE_MODE=mongodb`). Use `local` for development and `mongodb` on Render; production defaults to MongoDB if the setting is omitted. GridFS uses the existing Atlas database, in the `book_assets.files` and `book_assets.chunks` collections. The storage adapter is the boundary for a future storage provider.

To copy existing local assets into Atlas, run `npm run storage:migrate` on the computer that has `.private-books`, with `.env` pointing to the intended Atlas database. The migration verifies every file by reading it back and comparing its size and SHA-256 hash. It does not delete the local files, so keep them until the GridFS copy and deployment have been confirmed. Configure Render with the same database and `STORAGE_MODE=mongodb`; no API route or response changes are needed.

The migration prints the local bytes verified and the total GridFS bucket size. To check Atlas capacity, open the cluster in Atlas, inspect its Metrics/Disk Usage information, and compare it with the storage limit shown for the cluster's tier. GridFS file and chunk records count toward that database storage.

The original PDF is encrypted before storage. The existing PDF route returns only the encrypted bytes after session, paid-purchase, and PIN checks; it does not return the original PDF. Page and cover routes retain their existing access controls.
