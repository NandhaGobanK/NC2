import express from 'express';
import type { IncomingMessage, ServerResponse } from 'http';

let cachedApp: express.Express | null = null;

async function getVercelApp(): Promise<express.Express> {
  if (cachedApp) return cachedApp;

  const { createApiApp } = await import('../server.js');
  const apiApp = createApiApp();
  const wrapper = express();

  wrapper.use((req, _res, next) => {
    const rawUrl = req.url || '/api';
    const [pathname, search = ''] = rawUrl.split('?');

    if (search) {
      const params = new URLSearchParams(search);
      const rewrittenPath = params.get('__vercel_path');
      const rewrittenPayPath = params.get('__vercel_pay_path');
      if (rewrittenPath !== null) {
        params.delete('__vercel_path');
        const cleanSubpath = rewrittenPath.replace(/^\/+/, '');
        const remainingQuery = params.toString();
        req.url = `/api/${cleanSubpath}${remainingQuery ? `?${remainingQuery}` : ''}`;
      } else if (rewrittenPayPath !== null) {
        params.delete('__vercel_pay_path');
        const cleanPayPath = rewrittenPayPath.replace(/^\/+/, '');
        const remainingQuery = params.toString();
        req.url = `/${cleanPayPath}${remainingQuery ? `?${remainingQuery}` : ''}`;
      }
    } else if (pathname === '/api/index') {
      req.url = '/api';
    }

    next();
  });

  wrapper.use(apiApp);
  cachedApp = wrapper;
  return wrapper;
}

export default async function handler(
  req: IncomingMessage & { url?: string },
  res: ServerResponse
): Promise<void> {
  try {
    const app = await getVercelApp();
    app(req as Parameters<typeof app>[0], res as Parameters<typeof app>[1]);
  } catch (err) {
    console.error('[Vercel Serverless API Error]', err);
    if (!res.headersSent) {
      res.statusCode = 500;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(
        JSON.stringify({
          error: 'API server initialization failed. Check Vercel Runtime Logs and environment variables.',
        })
      );
    }
  }
}
