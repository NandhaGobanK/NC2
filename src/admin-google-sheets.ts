import { getApp, getApps, initializeApp } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
  type User,
} from 'firebase/auth';
import firebaseConfig from '../firebase-applet-config.json';

export const GOOGLE_SHEETS_SCOPES = ['https://www.googleapis.com/auth/spreadsheets'] as const;

const SHEETS_API_BASE = 'https://sheets.googleapis.com/v4/spreadsheets';
const DEFAULT_SHEET_TAB_NAME = 'Flat Inventory';

const app = getApps().length > 0 ? getApp() : initializeApp(firebaseConfig);
const auth = getAuth(app);

const provider = new GoogleAuthProvider();
GOOGLE_SHEETS_SCOPES.forEach((scope) => provider.addScope(scope));
provider.setCustomParameters({ prompt: 'select_account' });

// Keep the Google OAuth access token strictly in memory (never localStorage/sessionStorage).
let cachedAccessToken: string | null = null;
let cachedUser: User | null = null;
let isSigningIn = false;

type AuthListener = (state: { connected: boolean; email: string; displayName: string }) => void;
const authListeners = new Set<AuthListener>();

function emitAuthState(): void {
  const connected = Boolean(cachedAccessToken && cachedUser);
  const snapshot = {
    connected,
    email: connected ? String(cachedUser?.email || '') : '',
    displayName: connected ? String(cachedUser?.displayName || '') : '',
  };
  authListeners.forEach((cb) => {
    try {
      cb(snapshot);
    } catch {
      // ignore listener errors
    }
  });
}

onAuthStateChanged(auth, (user) => {
  if (user) {
    cachedUser = user;
    if (!cachedAccessToken && !isSigningIn) {
      cachedAccessToken = null;
    }
  } else {
    cachedUser = null;
    cachedAccessToken = null;
  }
  emitAuthState();
});

export interface SheetsAuthError extends Error {
  code?: string;
  status?: number;
}

function makeSheetsError(message: string, code: string, status?: number): SheetsAuthError {
  const err = new Error(message) as SheetsAuthError;
  err.code = code;
  if (status !== undefined) err.status = status;
  return err;
}

function clearToken(): void {
  cachedAccessToken = null;
  emitAuthState();
}

export function extractSpreadsheetId(rawInput: string): string {
  const trimmed = String(rawInput || '').trim();
  if (!trimmed) return '';
  const urlMatch = trimmed.match(/\/spreadsheets\/d\/([a-zA-Z0-9-_]+)/);
  if (urlMatch && urlMatch[1]) {
    return urlMatch[1];
  }
  if (/^[a-zA-Z0-9-_]{20,}$/.test(trimmed)) {
    return trimmed;
  }
  return '';
}

export function toPublicImageUrl(rawUrl: unknown): string {
  const s = String(rawUrl || '').trim();
  if (!s || /^data:/i.test(s) || /^blob:/i.test(s)) return '';
  if (/^https?:\/\//i.test(s)) {
    // Google Sheets IMAGE() cannot fetch localhost URLs
    if (/^https?:\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0)(:\d+)?(\/|$)/i.test(s)) {
      return '';
    }
    return s;
  }
  if (s.startsWith('/')) {
    const origin =
      typeof window !== 'undefined' && window.location && window.location.origin
        ? window.location.origin
        : '';
    const isLocal = /^https?:\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0)(:\d+)?$/i.test(origin);
    const publicOrigin =
      origin && /^https:\/\//i.test(origin) && !isLocal ? origin : 'https://www.neydhalclothing.in';
    return `${publicOrigin.replace(/\/+$/, '')}${s}`;
  }
  return '';
}

function toSafeSheetImageFormula(url: string): string {
  if (!url || !/^https?:\/\//i.test(url)) return '';
  const escaped = url.replace(/"/g, '""');
  return `=IMAGE("${escaped}", 1)`;
}

function sanitizeSheetCell(value: unknown, allowImageFormula = false): string | number {
  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : '';
  }
  if (value === null || value === undefined) return '';
  const str = String(value);
  if (allowImageFormula && str.startsWith('=IMAGE("')) {
    return str;
  }
  // Prevent unintended formula execution from product titles/descriptions in USER_ENTERED mode
  if (/^[=+\-@\t\r]/.test(str)) {
    return `'${str}`;
  }
  return str;
}

function columnIndexToA1(index: number): string {
  let n = index + 1;
  let col = '';
  while (n > 0) {
    const rem = (n - 1) % 26;
    col = String.fromCharCode(65 + rem) + col;
    n = Math.floor((n - 1) / 26);
  }
  return col;
}

function escapeSheetTabName(title: string): string {
  return `'${String(title || DEFAULT_SHEET_TAB_NAME).replace(/'/g, "''")}'`;
}

async function sheetsFetchJson<T>(url: string, init: RequestInit = {}): Promise<T> {
  if (!cachedAccessToken) {
    throw makeSheetsError(
      'Please sign in with Google to connect Google Sheets.',
      'AUTH_REQUIRED',
      401
    );
  }
  const headers = new Headers(init.headers || {});
  headers.set('Authorization', `Bearer ${cachedAccessToken}`);
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const res = await fetch(url, { ...init, headers });
  const text = await res.text().catch(() => '');
  let parsed: Record<string, unknown> = {};
  try {
    parsed = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    parsed = {};
  }

  if (!res.ok) {
    if (res.status === 401) {
      clearToken();
      throw makeSheetsError(
        'Your Google session expired. Please sign in with Google again.',
        'TOKEN_EXPIRED',
        401
      );
    }
    const errObj =
      parsed.error && typeof parsed.error === 'object'
        ? (parsed.error as Record<string, unknown>)
        : {};
    const msg = String(errObj.message || `Google Sheets API error (HTTP ${res.status}).`);
    throw makeSheetsError(msg, 'SHEETS_API_ERROR', res.status);
  }
  return parsed as T;
}

function buildFormattingRequests(opts: {
  sheetId: number;
  columnCount: number;
  dataRowCount: number;
  includeImages: boolean;
  imageColumnIndex: number;
  columnWidths?: number[];
}): Array<Record<string, unknown>> {
  const { sheetId, columnCount, dataRowCount, includeImages, imageColumnIndex, columnWidths } = opts;
  const totalRows = Math.max(1, dataRowCount + 1);
  const requests: Array<Record<string, unknown>> = [
    // Freeze header row
    {
      updateSheetProperties: {
        properties: {
          sheetId,
          gridProperties: {
            frozenRowCount: 1,
          },
        },
        fields: 'gridProperties.frozenRowCount',
      },
    },
    // Header row styling (Neydhal Plum #431067, white bold text)
    {
      repeatCell: {
        range: {
          sheetId,
          startRowIndex: 0,
          endRowIndex: 1,
          startColumnIndex: 0,
          endColumnIndex: columnCount,
        },
        cell: {
          userEnteredFormat: {
            backgroundColor: { red: 67 / 255, green: 16 / 255, blue: 103 / 255 },
            textFormat: {
              foregroundColor: { red: 1, green: 1, blue: 1 },
              bold: true,
              fontSize: 10,
            },
            horizontalAlignment: 'CENTER',
            verticalAlignment: 'MIDDLE',
            wrapStrategy: 'WRAP',
          },
        },
        fields:
          'userEnteredFormat(backgroundColor,textFormat,horizontalAlignment,verticalAlignment,wrapStrategy)',
      },
    },
    // Header row height
    {
      updateDimensionProperties: {
        range: {
          sheetId,
          dimension: 'ROWS',
          startIndex: 0,
          endIndex: 1,
        },
        properties: { pixelSize: 40 },
        fields: 'pixelSize',
      },
    },
    // Basic filter on entire table
    {
      setBasicFilter: {
        filter: {
          range: {
            sheetId,
            startRowIndex: 0,
            endRowIndex: totalRows,
            startColumnIndex: 0,
            endColumnIndex: columnCount,
          },
        },
      },
    },
  ];

  if (dataRowCount > 0) {
    // Vertical middle align + wrap for data rows
    requests.push({
      repeatCell: {
        range: {
          sheetId,
          startRowIndex: 1,
          endRowIndex: totalRows,
          startColumnIndex: 0,
          endColumnIndex: columnCount,
        },
        cell: {
          userEnteredFormat: {
            verticalAlignment: 'MIDDLE',
            wrapStrategy: 'WRAP',
          },
        },
        fields: 'userEnteredFormat(verticalAlignment,wrapStrategy)',
      },
    });
    // Row height: 80px when images are included so thumbnails display cleanly
    requests.push({
      updateDimensionProperties: {
        range: {
          sheetId,
          dimension: 'ROWS',
          startIndex: 1,
          endIndex: totalRows,
        },
        properties: { pixelSize: includeImages ? 80 : 28 },
        fields: 'pixelSize',
      },
    });
    // Center image cells
    if (includeImages && imageColumnIndex >= 0) {
      requests.push({
        repeatCell: {
          range: {
            sheetId,
            startRowIndex: 1,
            endRowIndex: totalRows,
            startColumnIndex: imageColumnIndex,
            endColumnIndex: imageColumnIndex + 1,
          },
          cell: {
            userEnteredFormat: {
              horizontalAlignment: 'CENTER',
              verticalAlignment: 'MIDDLE',
            },
          },
          fields: 'userEnteredFormat(horizontalAlignment,verticalAlignment)',
        },
      });
    }
  }

  // Column widths
  if (Array.isArray(columnWidths)) {
    columnWidths.forEach((px, idx) => {
      if (idx < columnCount && px > 0) {
        requests.push({
          updateDimensionProperties: {
            range: {
              sheetId,
              dimension: 'COLUMNS',
              startIndex: idx,
              endIndex: idx + 1,
            },
            properties: { pixelSize: px },
            fields: 'pixelSize',
          },
        });
      }
    });
  }

  return requests;
}

export interface InventorySheetPayload {
  title?: string;
  headers: string[];
  rows: Array<Array<string | number>>;
  includeImages: boolean;
  imageColumnIndex?: number;
  columnWidths?: number[];
}

export interface InventorySheetResult {
  spreadsheetId: string;
  spreadsheetUrl: string;
  sheetTitle: string;
  rowCount: number;
  title: string;
}

function normalizeGridValues(payload: InventorySheetPayload): Array<Array<string | number>> {
  const imageCol = payload.includeImages ? (payload.imageColumnIndex ?? 0) : -1;
  const headerRow = payload.headers.map((h) => sanitizeSheetCell(h, false));
  const dataRows = payload.rows.map((row) =>
    row.map((cell, idx) => sanitizeSheetCell(cell, idx === imageCol))
  );
  return [headerRow, ...dataRows];
}

export const NeydhalGoogleSheets = {
  isConnected(): boolean {
    return Boolean(cachedAccessToken && cachedUser);
  },

  getUserEmail(): string {
    return cachedAccessToken && cachedUser ? String(cachedUser.email || '') : '';
  },

  onAuthChange(cb: AuthListener): () => void {
    authListeners.add(cb);
    cb({
      connected: Boolean(cachedAccessToken && cachedUser),
      email: cachedAccessToken && cachedUser ? String(cachedUser.email || '') : '',
      displayName: cachedAccessToken && cachedUser ? String(cachedUser.displayName || '') : '',
    });
    return () => {
      authListeners.delete(cb);
    };
  },

  async signIn(): Promise<{ email: string; displayName: string }> {
    try {
      isSigningIn = true;
      const result = await signInWithPopup(auth, provider);
      const credential = GoogleAuthProvider.credentialFromResult(result);
      if (!credential?.accessToken) {
        throw makeSheetsError(
          'Could not obtain Google Sheets access permission. Please try again.',
          'MISSING_ACCESS_TOKEN'
        );
      }
      cachedAccessToken = credential.accessToken;
      cachedUser = result.user;
      emitAuthState();
      return {
        email: String(result.user.email || ''),
        displayName: String(result.user.displayName || ''),
      };
    } finally {
      isSigningIn = false;
    }
  },

  async signOut(): Promise<void> {
    try {
      await auth.signOut();
    } finally {
      cachedAccessToken = null;
      cachedUser = null;
      emitAuthState();
    }
  },

  extractSpreadsheetId,
  toPublicImageUrl,
  toSafeSheetImageFormula,

  async createInventorySheet(payload: InventorySheetPayload): Promise<InventorySheetResult> {
    const sheetTitle = DEFAULT_SHEET_TAB_NAME;
    const title = String(payload.title || 'Neydhal Clothing — Flat Inventory').trim().slice(0, 120);
    const values = normalizeGridValues(payload);
    const columnCount = Math.max(1, payload.headers.length);
    const rowCount = payload.rows.length;

    const created = await sheetsFetchJson<{
      spreadsheetId: string;
      spreadsheetUrl: string;
      properties?: { title?: string };
      sheets?: Array<{ properties?: { sheetId?: number; title?: string } }>;
    }>(SHEETS_API_BASE, {
      method: 'POST',
      body: JSON.stringify({
        properties: { title },
        sheets: [
          {
            properties: {
              title: sheetTitle,
              gridProperties: {
                rowCount: Math.max(50, rowCount + 5),
                columnCount: Math.max(10, columnCount),
                frozenRowCount: 1,
              },
            },
          },
        ],
      }),
    });

    const spreadsheetId = created.spreadsheetId;
    const firstSheet = created.sheets?.[0]?.properties;
    const targetSheetId = firstSheet?.sheetId ?? 0;
    const targetSheetTitle = firstSheet?.title || sheetTitle;
    const lastCol = columnIndexToA1(columnCount - 1);
    const range = `${escapeSheetTabName(targetSheetTitle)}!A1:${lastCol}${values.length}`;

    await sheetsFetchJson(
      `${SHEETS_API_BASE}/${encodeURIComponent(spreadsheetId)}/values/${encodeURIComponent(range)}?valueInputOption=USER_ENTERED`,
      {
        method: 'PUT',
        body: JSON.stringify({
          range,
          majorDimension: 'ROWS',
          values,
        }),
      }
    );

    const requests = buildFormattingRequests({
      sheetId: targetSheetId,
      columnCount,
      dataRowCount: rowCount,
      includeImages: payload.includeImages,
      imageColumnIndex: payload.imageColumnIndex ?? 0,
      columnWidths: payload.columnWidths,
    });
    await sheetsFetchJson(
      `${SHEETS_API_BASE}/${encodeURIComponent(spreadsheetId)}:batchUpdate`,
      {
        method: 'POST',
        body: JSON.stringify({ requests }),
      }
    );

    return {
      spreadsheetId,
      spreadsheetUrl:
        created.spreadsheetUrl || `https://docs.google.com/spreadsheets/d/${spreadsheetId}/edit`,
      sheetTitle: targetSheetTitle,
      rowCount,
      title: created.properties?.title || title,
    };
  },

  async updateInventorySheet(
    rawSpreadsheetIdOrUrl: string,
    payload: InventorySheetPayload
  ): Promise<InventorySheetResult> {
    const spreadsheetId = extractSpreadsheetId(rawSpreadsheetIdOrUrl);
    if (!spreadsheetId) {
      throw makeSheetsError(
        'Please paste a valid Google Sheet URL or spreadsheet ID.',
        'INVALID_SPREADSHEET_ID'
      );
    }

    // Never hardcode "Sheet1" — always read sheet metadata first.
    const meta = await sheetsFetchJson<{
      spreadsheetId?: string;
      spreadsheetUrl?: string;
      properties?: { title?: string };
      sheets?: Array<{
        properties?: {
          sheetId?: number;
          title?: string;
          gridProperties?: { rowCount?: number; columnCount?: number };
        };
      }>;
    }>(
      `${SHEETS_API_BASE}/${encodeURIComponent(spreadsheetId)}?fields=spreadsheetId,spreadsheetUrl,properties.title,sheets(properties(sheetId,title,gridProperties(rowCount,columnCount)))`
    );

    const sheets = Array.isArray(meta.sheets) ? meta.sheets : [];
    const matchedSheet =
      sheets.find((s) => s.properties?.title === DEFAULT_SHEET_TAB_NAME) || sheets[0];
    if (!matchedSheet?.properties || matchedSheet.properties.sheetId === undefined) {
      throw makeSheetsError('No worksheet tabs found in that spreadsheet.', 'NO_SHEET_TAB');
    }

    const targetSheetId = matchedSheet.properties.sheetId;
    const targetSheetTitle = matchedSheet.properties.title || DEFAULT_SHEET_TAB_NAME;
    const currentGridRows = matchedSheet.properties.gridProperties?.rowCount ?? 1000;
    const currentGridCols = matchedSheet.properties.gridProperties?.columnCount ?? 26;

    const values = normalizeGridValues(payload);
    const columnCount = Math.max(1, payload.headers.length);
    const rowCount = payload.rows.length;

    // Expand grid if needed before writing
    const preRequests: Array<Record<string, unknown>> = [];
    if (values.length > currentGridRows || columnCount > currentGridCols) {
      preRequests.push({
        updateSheetProperties: {
          properties: {
            sheetId: targetSheetId,
            gridProperties: {
              rowCount: Math.max(currentGridRows, values.length + 5),
              columnCount: Math.max(currentGridCols, columnCount),
            },
          },
          fields: 'gridProperties(rowCount,columnCount)',
        },
      });
    }
    if (preRequests.length > 0) {
      await sheetsFetchJson(
        `${SHEETS_API_BASE}/${encodeURIComponent(spreadsheetId)}:batchUpdate`,
        {
          method: 'POST',
          body: JSON.stringify({ requests: preRequests }),
        }
      );
    }

    // Clear existing tab values before writing the fresh flat inventory snapshot
    const clearRange = escapeSheetTabName(targetSheetTitle);
    await sheetsFetchJson(
      `${SHEETS_API_BASE}/${encodeURIComponent(spreadsheetId)}/values/${encodeURIComponent(clearRange)}:clear`,
      {
        method: 'POST',
        body: JSON.stringify({}),
      }
    );

    const lastCol = columnIndexToA1(columnCount - 1);
    const writeRange = `${escapeSheetTabName(targetSheetTitle)}!A1:${lastCol}${values.length}`;
    await sheetsFetchJson(
      `${SHEETS_API_BASE}/${encodeURIComponent(spreadsheetId)}/values/${encodeURIComponent(writeRange)}?valueInputOption=USER_ENTERED`,
      {
        method: 'PUT',
        body: JSON.stringify({
          range: writeRange,
          majorDimension: 'ROWS',
          values,
        }),
      }
    );

    const requests = buildFormattingRequests({
      sheetId: targetSheetId,
      columnCount,
      dataRowCount: rowCount,
      includeImages: payload.includeImages,
      imageColumnIndex: payload.imageColumnIndex ?? 0,
      columnWidths: payload.columnWidths,
    });
    await sheetsFetchJson(
      `${SHEETS_API_BASE}/${encodeURIComponent(spreadsheetId)}:batchUpdate`,
      {
        method: 'POST',
        body: JSON.stringify({ requests }),
      }
    );

    return {
      spreadsheetId,
      spreadsheetUrl:
        meta.spreadsheetUrl || `https://docs.google.com/spreadsheets/d/${spreadsheetId}/edit`,
      sheetTitle: targetSheetTitle,
      rowCount,
      title: meta.properties?.title || spreadsheetId,
    };
  },
};

declare global {
  interface Window {
    NeydhalGoogleSheets?: typeof NeydhalGoogleSheets;
  }
}

window.NeydhalGoogleSheets = NeydhalGoogleSheets;
