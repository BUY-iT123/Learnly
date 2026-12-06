import { createCanvas, loadImage } from '@napi-rs/canvas';
import { execFile as execFileCallback } from 'node:child_process';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import * as pdfjs from 'pdfjs-dist/legacy/build/pdf.mjs';

const execFile = promisify(execFileCallback);

const MAX_PAGES = 500;
const MAX_PAGE_PIXELS = 16_000_000;
const RENDER_SCALE = 2.5;

export class BookProcessingError extends Error {
  constructor(code, message, { cause, stage, pageNumber } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'BookProcessingError';
    this.code = code;
    this.stage = stage;
    this.pageNumber = pageNumber;
  }
}

function logPdfProcessingFailure(error, stage, pageNumber) {
  const cause = error.cause || error;
  const details = {
    stage: error.stage || stage,
    pageNumber: error.pageNumber || pageNumber,
    errorName: cause.name || 'Error',
    errorCode: typeof cause.code === 'string' || typeof cause.code === 'number' ? cause.code : undefined,
    errorMessage: String(cause.message || error.message || 'Unknown PDF processing error').slice(0, 1000),
  };
  if (cause.stderr) details.stderr = String(cause.stderr).slice(0, 1000);
  console.error('Learnly PDF processing failed:', JSON.stringify(details));
}

export function detectCoverType(buffer) {
  if (buffer.length >= 8 && buffer.subarray(0, 8).equals(Buffer.from([137,80,78,71,13,10,26,10]))) return { mime: 'image/png', extension: 'png' };
  if (buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) return { mime: 'image/jpeg', extension: 'jpg' };
  if (buffer.length >= 12 && buffer.toString('ascii', 0, 4) === 'RIFF' && buffer.toString('ascii', 8, 12) === 'WEBP') return { mime: 'image/webp', extension: 'webp' };
  return null;
}

export async function validateCoverImage(buffer) {
  const type = detectCoverType(buffer);
  if (!type) throw new BookProcessingError('INVALID_COVER', 'Cover picture must be a PNG, JPG, or WEBP image.');
  try {
    const image = await loadImage(buffer);
    if (!image.width || !image.height || image.width * image.height > MAX_PAGE_PIXELS) {
      throw new BookProcessingError('COVER_TOO_LARGE', 'Cover picture dimensions are too large. Choose a smaller image.');
    }
    return type;
  } catch (error) {
    if (error instanceof BookProcessingError) throw error;
    throw new BookProcessingError('INVALID_COVER', 'Cover picture must be a PNG, JPG, or WEBP image.');
  }
}

export async function convertPdfToPageImages(pdfBuffer, onPage) {
  if (!Buffer.isBuffer(pdfBuffer) || pdfBuffer.length < 8 || pdfBuffer.subarray(0, 1024).indexOf(Buffer.from('%PDF-')) < 0) {
    throw new BookProcessingError('INVALID_PDF', 'Book file must be a valid PDF.');
  }

  let document;
  let stage = 'poppler';
  let pageNumber;
  try {
    // Prefer Poppler when installed. Its renderer handles some PDFs that crash
    // the native canvas renderer on Windows.
    const popplerPages = await convertWithPoppler(pdfBuffer, onPage);
    if (popplerPages) return popplerPages;

    stage = 'pdfjs-open';
    const task = pdfjs.getDocument({
      data: new Uint8Array(pdfBuffer),
      disableFontFace: false,
      isEvalSupported: false,
      useSystemFonts: true,
      stopAtErrors: true,
      verbosity: 0,
    });
    document = await task.promise;
    if (!document.numPages) throw new BookProcessingError('EMPTY_PDF', 'Book file must contain at least one page.');
    if (document.numPages > MAX_PAGES) throw new BookProcessingError('TOO_MANY_PAGES', `Book file has too many pages. Maximum is ${MAX_PAGES}.`);

    const pages = [];
    for (let currentPageNumber = 1; currentPageNumber <= document.numPages; currentPageNumber += 1) {
      pageNumber = currentPageNumber;
      stage = 'pdfjs-page-setup';
      const page = await document.getPage(pageNumber);
      const base = page.getViewport({ scale: RENDER_SCALE });
      const pixelScale = Math.min(1, Math.sqrt(MAX_PAGE_PIXELS / (base.width * base.height)));
      const viewport = page.getViewport({ scale: RENDER_SCALE * pixelScale });
      const width = Math.ceil(viewport.width);
      const height = Math.ceil(viewport.height);
      if (!width || !height || width * height > MAX_PAGE_PIXELS) {
        throw new BookProcessingError('PAGE_TOO_LARGE', `Page ${pageNumber} is too large to convert.`);
      }

      const canvas = createCanvas(width, height);
      const context = canvas.getContext('2d');
      let pageStage = 'pdfjs-render';
      try {
        stage = pageStage;
        await page.render({ canvasContext: context, viewport }).promise;
        stage = pageStage = 'png-encode';
        const image = await canvas.encode('png');
        stage = pageStage = 'store-page';
        const stored = await onPage({ pageNumber, width, height, image: Buffer.from(image) });
        pages.push({ page_number: pageNumber, width, height, content_type: 'image/png', object_key: stored?.object_key });
      } catch (error) {
        if (error instanceof BookProcessingError) throw error;
        throw new BookProcessingError('PDF_RENDER_FAILED', 'Book file must be a readable PDF.', { cause: error, stage: pageStage, pageNumber });
      } finally {
        page.cleanup();
        canvas.width = 0;
        canvas.height = 0;
      }
    }
    return pages;
  } catch (error) {
    const failure = error instanceof BookProcessingError
      ? error
      : new BookProcessingError('PDF_RENDER_FAILED', 'Book file must be a readable PDF.', { cause: error, stage, pageNumber });
    logPdfProcessingFailure(failure, stage, pageNumber);
    throw failure;
  } finally {
    await document?.destroy().catch(() => {});
  }
}


async function convertWithPoppler(pdfBuffer, onPage) {
  for (const executable of ['pdfinfo', 'pdftoppm']) {
    try {
      await execFile(executable, ['-v'], { windowsHide: true, timeout: 10_000 });
    } catch (error) {
      if (error.code === 'ENOENT') return null;
      if (![1, 2].includes(error.code)) return null;
    }
  }

  let tempDirectory;
  let stage = 'poppler-temp-setup';
  let pageNumber;
  try {
    tempDirectory = await mkdtemp(path.join(os.tmpdir(), 'learnly-pdf-'));
    const inputPath = path.join(tempDirectory, 'input.pdf');
    const outputPrefix = path.join(tempDirectory, 'page');
    await writeFile(inputPath, pdfBuffer, { flag: 'wx' });

    stage = 'poppler-pdfinfo';
    const { stdout: info } = await execFile('pdfinfo', [inputPath], { windowsHide: true, timeout: 30_000, maxBuffer: 2 * 1024 * 1024 });
    const pageCount = Number(info.match(/^Pages:\s+(\d+)/m)?.[1]);
    if (!Number.isInteger(pageCount) || pageCount < 1) throw new BookProcessingError('INVALID_PDF', 'Book file must contain at least one page.');
    if (pageCount > MAX_PAGES) throw new BookProcessingError('TOO_MANY_PAGES', `Book file has too many pages. Maximum is ${MAX_PAGES}.`);

    stage = 'poppler-render';
    await execFile('pdftoppm', ['-png', '-scale-to', '3000', inputPath, outputPrefix], { windowsHide: true, timeout: Math.max(120_000, pageCount * 30_000), maxBuffer: 4 * 1024 * 1024 });
    stage = 'poppler-list-pages';
    const outputFiles = await readdir(tempDirectory);
    const pageFiles = new Map();
    for (const fileName of outputFiles) {
      const match = /^page-(\d+)\.png$/i.exec(fileName);
      if (match) pageFiles.set(Number(match[1]), path.join(tempDirectory, fileName));
    }
    if (pageCount === 1 && outputFiles.includes('page.png')) pageFiles.set(1, path.join(tempDirectory, 'page.png'));

    const pages = [];
    for (let currentPageNumber = 1; currentPageNumber <= pageCount; currentPageNumber += 1) {
      pageNumber = currentPageNumber;
      stage = 'poppler-read-page';
      const pagePath = pageFiles.get(pageNumber);
      if (!pagePath) throw new BookProcessingError('PDF_RENDER_FAILED', `Page ${pageNumber} could not be converted.`, { stage, pageNumber });
      const image = await readFile(pagePath);
      if (image.length < 24 || image.toString('hex', 0, 8) !== '89504e470d0a1a0a') {
        throw new BookProcessingError('PDF_RENDER_FAILED', `Page ${pageNumber} could not be converted.`, { stage, pageNumber });
      }
      const width = image.readUInt32BE(16);
      const height = image.readUInt32BE(20);
      stage = 'store-page';
      const stored = await onPage({ pageNumber, width, height, image });
      pages.push({ page_number: pageNumber, width, height, content_type: 'image/png', object_key: stored?.object_key });
    }
    return pages;
  } catch (error) {
    if (error instanceof BookProcessingError) throw error;
    throw new BookProcessingError('PDF_RENDER_FAILED', 'Book file must be a readable PDF.', { cause: error, stage, pageNumber });
  } finally {
    if (tempDirectory) await rm(tempDirectory, { recursive: true, force: true }).catch(() => {});
  }
}
