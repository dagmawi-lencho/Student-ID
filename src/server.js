import express from 'express';
import mongoose from 'mongoose';
import cors from 'cors';
import dotenv from 'dotenv';
import IdRecord from './models/IdRecord.js';
import { fieldsTo16DigitCode, verifyCode16ForFields } from './crypto.js';
import crypto from 'crypto';

dotenv.config();

const app = express();
app.use(express.json({ limit: '2mb' }));
app.use(cors({
	origin: ['http://localhost:8000', 'http://127.0.0.1:8000'],
	methods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
	credentials: false
}));

const PORT = process.env.PORT || 3001;
const MONGODB_URI = process.env.MONGODB_URI;
const CODE_VERSION = process.env.CODE_VERSION || 'V1';
const CODE_SECRET = process.env.CODE_SECRET || 'TEMARI_V1';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'changeme';
const ADMIN_TOKEN_SECRET = process.env.ADMIN_TOKEN_SECRET || 'admin_token_secret';

if (!MONGODB_URI) {
	console.warn('⚠️  MONGODB_URI is not set. The server will start but database operations will fail until it is configured.');
}

async function connectDbOnce() {
	if (!MONGODB_URI) return;
	try {
		await mongoose.connect(MONGODB_URI, { dbName: 'temari' });
		console.log('✅ Connected to MongoDB');
	} catch (err) {
		console.error('❌ MongoDB connection error:', err.message);
	}
}
connectDbOnce();

function sanitizeFields(input) {
	const f = input || {};
	return {
		id: (f.id ?? '').toString(),
		name: (f.name ?? '').toString(),
		sex: (f.sex ?? '').toString(),
		grade: (f.grade ?? '').toString(),
		age: (f.age ?? '').toString(),
		phone: (f.phone ?? '').toString(),
		notes: (f.notes ?? '').toString()
	};
}

// -----------------
// Admin auth helpers
// -----------------
function signToken(payload) {
	const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
	const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
	const data = `${header}.${body}`;
	const sig = crypto.createHmac('sha256', ADMIN_TOKEN_SECRET).update(data).digest('base64url');
	return `${data}.${sig}`;
}

function verifyToken(token) {
	try {
		const [h, b, s] = token.split('.');
		if (!h || !b || !s) return null;
		const sig = crypto.createHmac('sha256', ADMIN_TOKEN_SECRET).update(`${h}.${b}`).digest('base64url');
		if (sig !== s) return null;
		const payload = JSON.parse(Buffer.from(b, 'base64url').toString('utf8'));
		if (payload.exp && Date.now() > payload.exp) return null;
		return payload;
	} catch {
		return null;
	}
}

function requireAdmin(req, res, next) {
	const auth = req.headers.authorization || '';
	const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
	const payload = verifyToken(token);
	if (!payload) return res.status(401).json({ ok: false, error: 'unauthorized' });
	next();
}

// -----------------
// Admin routes
// -----------------
app.post('/api/admin/login', (req, res) => {
	const password = (req.body?.password || '').toString();
	if (!password || password !== ADMIN_PASSWORD) {
		return res.status(401).json({ ok: false, error: 'invalid_credentials' });
	}
	const ttlMs = 2 * 60 * 60 * 1000; // 2h
	const token = signToken({ sub: 'admin', iat: Date.now(), exp: Date.now() + ttlMs });
	return res.json({ ok: true, token, ttlMs });
});

// List with filters/pagination
app.get('/api/ids', requireAdmin, async (req, res) => {
	try {
		const page = Math.max(parseInt(req.query.page) || 1, 1);
		const limit = Math.min(Math.max(parseInt(req.query.limit) || 20, 1), 100);
		const skip = (page - 1) * limit;
		const q = (req.query.q || '').toString().trim();
		const grade = (req.query.grade || '').toString().trim();
		const sex = (req.query.sex || '').toString().trim();
		const from = req.query.from ? new Date(req.query.from) : null;
		const to = req.query.to ? new Date(req.query.to) : null;
		const includeDeleted = req.query.includeDeleted === 'true';
		const sort = (req.query.sort || '-createdAt').toString();
		const filter = {};
		if (!includeDeleted) filter.deletedAt = { $exists: false };
		if (q) {
			filter.$or = [
				{ name: { $regex: q, $options: 'i' } },
				{ id: { $regex: q, $options: 'i' } },
				{ _id: { $regex: q, $options: 'i' } }
			];
		}
		if (grade) filter.grade = grade;
		if (sex) filter.sex = sex;
		if (from || to) {
			filter.createdAt = {};
			if (from) filter.createdAt.$gte = from;
			if (to) filter.createdAt.$lte = to;
		}
		const [items, total] = await Promise.all([
			IdRecord.find(filter).sort(sort).skip(skip).limit(limit).lean(),
			IdRecord.countDocuments(filter)
		]);
		return res.json({ ok: true, items, page, limit, total });
	} catch (e) {
		console.error('GET /api/ids error:', e);
		return res.status(500).json({ ok: false, error: 'server_error' });
	}
});

app.get('/api/ids/:id', requireAdmin, async (req, res) => {
	const id = req.params.id;
	const doc = await IdRecord.findById(id).lean();
	if (!doc) return res.status(404).json({ ok: false, error: 'not_found' });
	return res.json({ ok: true, doc });
});

app.delete('/api/ids/:id', requireAdmin, async (req, res) => {
	const id = req.params.id;
	await IdRecord.updateOne({ _id: id }, { $set: { deletedAt: new Date() } });
	return res.json({ ok: true });
});

app.post('/api/ids/:id/restore', requireAdmin, async (req, res) => {
	const id = req.params.id;
	await IdRecord.updateOne({ _id: id }, { $unset: { deletedAt: 1 } });
	return res.json({ ok: true });
});

app.get('/api/ids/export.csv', requireAdmin, async (req, res) => {
	try {
		// Reuse same filter parsing as list
		const q = (req.query.q || '').toString().trim();
		const grade = (req.query.grade || '').toString().trim();
		const sex = (req.query.sex || '').toString().trim();
		const from = req.query.from ? new Date(req.query.from) : null;
		const to = req.query.to ? new Date(req.query.to) : null;
		const includeDeleted = req.query.includeDeleted === 'true';
		const sort = (req.query.sort || '-createdAt').toString();
		const filter = {};
		if (!includeDeleted) filter.deletedAt = { $exists: false };
		if (q) {
			filter.$or = [
				{ name: { $regex: q, $options: 'i' } },
				{ id: { $regex: q, $options: 'i' } },
				{ _id: { $regex: q, $options: 'i' } }
			];
		}
		if (grade) filter.grade = grade;
		if (sex) filter.sex = sex;
		if (from || to) {
			filter.createdAt = {};
			if (from) filter.createdAt.$gte = from;
			if (to) filter.createdAt.$lte = to;
		}
		const items = await IdRecord.find(filter).sort(sort).lean();
		const header = ['code16','studentId','name','sex','grade','age','phone','createdAt'];
		const rows = items.map(it => [
			it._id, it.id, it.name, it.sex, it.grade, it.age, it.phone ?? '', new Date(it.createdAt).toISOString()
		]);
		const csv = [header.join(','), ...rows.map(r => r.map(v => {
			const s = (v ?? '').toString();
			return /[",\n]/.test(s) ? `"${s.replace(/"/g,'""')}"` : s;
		}).join(','))].join('\n');
		res.setHeader('Content-Type', 'text/csv');
		res.setHeader('Content-Disposition', 'attachment; filename=\"ids-export.csv\"');
		return res.send(csv);
	} catch (e) {
		console.error('GET /api/ids/export.csv error:', e);
		return res.status(500).json({ ok: false, error: 'server_error' });
	}
});

app.get('/api/ids/stats', requireAdmin, async (req, res) => {
	const total = await IdRecord.countDocuments({ deletedAt: { $exists: false } });
	const last7 = await IdRecord.countDocuments({ createdAt: { $gte: new Date(Date.now() - 7*24*60*60*1000) }, deletedAt: { $exists: false }});
	const byGrade = await IdRecord.aggregate([
		{ $match: { deletedAt: { $exists: false } } },
		{ $group: { _id: '$grade', count: { $sum: 1 } } },
		{ $sort: { count: -1 } }
	]);
	return res.json({ ok: true, total, last7, byGrade });
});
app.post('/api/ids', async (req, res) => {
	try {
		const fields = sanitizeFields(req.body?.fields || req.body);
		let code16 = req.body?.code16 || '';
		const computed = fieldsTo16DigitCode(fields, { codeVersion: CODE_VERSION, codeSecret: CODE_SECRET });
		if (code16 && code16 !== computed) {
			return res.status(400).json({ ok: false, error: 'code16 mismatch' });
		}
		code16 = computed;
		const doc = {
			_id: code16,
			...fields,
			codeVersion: CODE_VERSION,
			createdAt: new Date()
		};
		await IdRecord.updateOne({ _id: code16 }, { $set: doc }, { upsert: true });
		return res.json({ ok: true, _id: code16 });
	} catch (err) {
		console.error('POST /api/ids error:', err);
		return res.status(500).json({ ok: false, error: 'server_error' });
	}
});

app.post('/api/ids/bulk', async (req, res) => {
	try {
		const items = Array.isArray(req.body?.items) ? req.body.items : [];
		if (!items.length) return res.json({ ok: true, upserts: 0 });
		const ops = items.map((it) => {
			const fields = sanitizeFields(it.fields || it);
			const code16Computed = fieldsTo16DigitCode(fields, { codeVersion: CODE_VERSION, codeSecret: CODE_SECRET });
			const id = code16Computed;
			return {
				updateOne: {
					filter: { _id: id },
					update: {
						$set: {
							_id: id,
							...fields,
							codeVersion: CODE_VERSION,
							createdAt: new Date()
						}
					},
					upsert: true
				}
			};
		});
		const result = await IdRecord.bulkWrite(ops, { ordered: false });
		return res.json({ ok: true, result });
	} catch (err) {
		console.error('POST /api/ids/bulk error:', err);
		return res.status(500).json({ ok: false, error: 'server_error' });
	}
});

// Public stats endpoint (no auth) for lightweight dashboard
app.get('/api/stats', async (req, res) => {
	try {
		const total = await IdRecord.countDocuments({ deletedAt: { $exists: false } });
		const last7 = await IdRecord.countDocuments({
			createdAt: { $gte: new Date(Date.now() - 7*24*60*60*1000) },
			deletedAt: { $exists: false }
		});
		const byGrade = await IdRecord.aggregate([
			{ $match: { deletedAt: { $exists: false } } },
			{ $group: { _id: '$grade', count: { $sum: 1 } } },
			{ $sort: { count: -1 } }
		]);
		return res.json({ ok: true, total, last7, byGrade });
	} catch (e) {
		console.error('GET /api/stats error:', e);
		return res.status(500).json({ ok: false, error: 'server_error' });
	}
});

app.listen(PORT, () => {
	console.log(`✅ Temari backend listening on http://localhost:${PORT}`);
});


