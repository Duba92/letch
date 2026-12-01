import 'dotenv/config';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { z } from 'zod';
import {
  applySecurityHeaders,
  createCorsMiddleware,
  createRateLimiterWithHealth,
  resolveTrustProxySetting,
  type DeploymentPlatform,
  type RateLimitStore,
} from './server/middleware/rateLimit.ts';
import { buildPracticalAdvice } from './server/services/adviceEngine.ts';
import {
  runAutoCheckPipeline,
  runTextCheckPipeline,
  runUrlCheckPipeline,
} from './server/services/checkOrchestrator.ts';
import { generateTailoredAdviceWithGemini } from './server/services/geminiAnalyzer.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const LanguageSchema = z.enum(['en', 'om']).default('en');

const SubTypeSchema = z.enum([
  'website_url',
  'sms',
  'whatsapp',
  'telegram',
  'email',
  'online_job',
  'remote_work',
  'freelance_offer',
  'scholarship',
  'investment_offer',
  'online_business',
  'payment_request',
  'other_opportunity',
]);

const sanitizeControlChars = (val: string) =>
  val.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');

const CheckUrlBodySchema = z.object({
  url: z
    .string()
    .transform(sanitizeControlChars)
    .pipe(
      z
        .string()
        .trim()
        .min(3, 'Please enter a website URL to check.')
        .max(2048, 'URL exceeds maximum allowed length (2048 characters).')
    ),
  language: LanguageSchema.optional(),
});

const CheckTextBodySchema = z.object({
  content: z
    .string()
    .transform(sanitizeControlChars)
    .pipe(
      z
        .string()
        .trim()
        .min(5, 'Please paste the message or opportunity details to check.')
        .max(8000, 'Text exceeds maximum allowed length (8000 characters).')
    ),
  subType: SubTypeSchema.optional(),
  language: LanguageSchema.optional(),
  senderInfo: z
    .string()
    .transform(sanitizeControlChars)
    .pipe(z.string().trim().max(240))
    .optional(),
});

const GenerateAdviceBodySchema = z.object({
  status: z.enum(['MALICIOUS', 'SUSPICIOUS', 'NO KNOWN THREAT', 'UNKNOWN']),
  inputType: SubTypeSchema.default('other_opportunity'),
  indicators: z.array(z.string().trim().max(300)).max(15).default([]),
  language: LanguageSchema.optional(),
  affectedScenario: z
    .enum(['clicked_link', 'paid_money', 'shared_credentials', 'none'])
    .optional(),
});

export interface CreateAppOptions {
  trustProxy?: boolean | number | string;
  platform?: DeploymentPlatform;
  rateLimitStore?: RateLimitStore;
  rateLimitWindowMs?: number;
  rateLimitMaxRequests?: number;
  allowedOrigins?: string[];
  probeRedisOnHealth?: boolean;
}

export function createApp(options?: CreateAppOptions) {
  const app = express();
  app.disable('x-powered-by');
  const trustProxy = options?.trustProxy ?? resolveTrustProxySetting();
  app.set('trust proxy', trustProxy);

  app.use(applySecurityHeaders);
  app.use('/api', createCorsMiddleware(options?.allowedOrigins));
  app.use(express.json({ limit: '32kb' }));

  const rateLimitCtrl = createRateLimiterWithHealth({
    windowMs: options?.rateLimitWindowMs ?? 60_000,
    maxRequests: options?.rateLimitMaxRequests ?? 30,
    store: options?.rateLimitStore,
    trustProxy,
    platform: options?.platform,
    probeRedisOnHealth: options?.probeRedisOnHealth,
  });
  app.use('/api', rateLimitCtrl.middleware);

  app.get('/api/health', async (_req: Request, res: Response) => {
    const hasGemini = Boolean(
      process.env.GEMINI_API_KEY?.trim() &&
        process.env.GEMINI_API_KEY.trim() !== 'MY_GEMINI_API_KEY'
    );
    const hasSafeBrowsing = Boolean(
      process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim()
    );
    const hasUrlhausKey = Boolean(process.env.URLHAUS_AUTH_KEY?.trim());
    const rateLimitHealth = await rateLimitCtrl.getHealthStatus();

    res.json({
      status: 'ok',
      service: 'LetCheck API',
      capabilities: {
        gemini: hasGemini,
        openPhish: true,
        phishStats: true,
        googleDns: true,
        googleSafeBrowsing: hasSafeBrowsing,
        urlhausConfigured: hasUrlhausKey,
        distributedRateLimit: rateLimitHealth.mode === 'distributed',
      },
      rateLimit: {
        mode: rateLimitHealth.mode,
        redisStatus: rateLimitHealth.redisStatus,
      },
    });
  });

  app.post('/api/check', async (req: Request, res: Response) => {
    const parsed = CheckTextBodySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error:
          parsed.error.issues[0]?.message ??
          'Please paste a link, message, job offer, or payment request to check.',
      });
      return;
    }

    try {
      const report = await runAutoCheckPipeline(
        parsed.data.content,
        parsed.data.language ?? 'en'
      );
      res.json(report);
    } catch {
      res.status(500).json({
        error: 'Unable to complete the safety check right now. Please try again.',
      });
    }
  });

  app.post('/api/check-url', async (req: Request, res: Response) => {
    const parsed = CheckUrlBodySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: parsed.error.issues[0]?.message ?? 'Invalid URL check request.',
      });
      return;
    }

    try {
      const report = await runUrlCheckPipeline(
        parsed.data.url,
        parsed.data.language ?? 'en'
      );
      res.json(report);
    } catch {
      res.status(500).json({
        error: 'Unable to complete URL check right now. Please try again.',
      });
    }
  });

  app.post('/api/check-message', async (req: Request, res: Response) => {
    const parsed = CheckTextBodySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error:
          parsed.error.issues[0]?.message ?? 'Invalid message check request.',
      });
      return;
    }

    try {
      const subType = parsed.data.subType ?? 'sms';
      const report = await runTextCheckPipeline({
        content: parsed.data.content,
        subType,
        language: parsed.data.language ?? 'en',
        senderInfo: parsed.data.senderInfo,
      });
      res.json(report);
    } catch {
      res.status(500).json({
        error: 'Unable to complete message check right now. Please try again.',
      });
    }
  });

  app.post('/api/check-opportunity', async (req: Request, res: Response) => {
    const parsed = CheckTextBodySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error:
          parsed.error.issues[0]?.message ??
          'Invalid opportunity check request.',
      });
      return;
    }

    try {
      const subType = parsed.data.subType ?? 'online_job';
      const report = await runTextCheckPipeline({
        content: parsed.data.content,
        subType,
        language: parsed.data.language ?? 'en',
        senderInfo: parsed.data.senderInfo,
      });
      res.json(report);
    } catch {
      res.status(500).json({
        error:
          'Unable to complete opportunity check right now. Please try again.',
      });
    }
  });

  app.post('/api/generate-advice', async (req: Request, res: Response) => {
    const parsed = GenerateAdviceBodySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error:
          parsed.error.issues[0]?.message ?? 'Invalid advice request payload.',
      });
      return;
    }

    try {
      const language = parsed.data.language ?? 'en';
      const aiAdvice = await generateTailoredAdviceWithGemini({
        status: parsed.data.status,
        inputType: parsed.data.inputType,
        indicators: parsed.data.indicators,
        language,
        affectedScenario: parsed.data.affectedScenario,
      });

      const advice = buildPracticalAdvice({
        status: parsed.data.status,
        subType: parsed.data.inputType,
        language,
        hasUrls: parsed.data.inputType === 'website_url' || parsed.data.affectedScenario === 'clicked_link',
        indicatorCodes: [],
        affectedScenario: parsed.data.affectedScenario,
        aiAdvice: aiAdvice.data,
      });

      res.json({
        ai_enhanced: aiAdvice.available,
        ...advice,
      });
    } catch {
      res.status(500).json({
        error: 'Unable to generate practical advice right now.',
      });
    }
  });

  // Safe JSON payload error handler (e.g., malformed JSON or body > 32kb)
  app.use(
    (err: unknown, _req: Request, res: Response, _next: NextFunction): void => {
      if (
        err &&
        typeof err === 'object' &&
        'type' in err &&
        (err as { type?: string }).type === 'entity.too.large'
      ) {
        res.status(413).json({
          error: 'Submitted content is too large. Please keep text under 8,000 characters.',
        });
        return;
      }
      if (err instanceof SyntaxError) {
        res.status(400).json({ error: 'Malformed JSON request body.' });
        return;
      }
      res.status(500).json({ error: 'Unexpected server error.' });
    }
  );

  return app;
}

async function startServer() {
  const app = createApp();
  const PORT = Number(process.env.PORT) || 3000;
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`LetCheck server listening on http://0.0.0.0:${PORT}`);
  });
}

// Only start listening when executed directly as server entrypoint
const isMainModule =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(__filename);

if (isMainModule) {
  startServer();
}
