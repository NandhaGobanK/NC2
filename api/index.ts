import express from 'express';
import { createApiApp } from '../server';

const apiApp = createApiApp();
const vercelApp = express();

vercelApp.use((req, _res, next) => {
  const rawUrl = req.url || '/api';
  const [pathname, search = ''] = rawUrl.split('?');

  if (search) {
    const params = new URLSearchParams(search);
    const rewrittenPath = params.get('__vercel_path');
    if (rewrittenPath !== null) {
      params.delete('__vercel_path');
      const cleanSubpath = rewrittenPath.replace(/^\/+/, '');
      const remainingQuery = params.toString();
      req.url = `/api/${cleanSubpath}${remainingQuery ? `?${remainingQuery}` : ''}`;
    }
  } else if (pathname === '/api/index') {
    req.url = '/api';
  }

  next();
});

vercelApp.use(apiApp);

export default vercelApp;
