import crypto from 'crypto';

function canonicalizeFields(fields) {
	const norm = (s) => (s ?? '')
		.toString()
		.trim()
		.replace(/\s+/g, ' ')
		.toUpperCase();
	return [
		norm(fields.name),
		norm(fields.phone),
		norm(fields.age),
		norm(fields.sex),
		norm(fields.grade),
		norm(fields.id)
	].join('|');
}

function luhnCheckDigit(number15) {
	let sum = 0;
	let alt = true;
	for (let i = number15.length - 1; i >= 0; i--) {
		let n = number15.charCodeAt(i) - 48;
		if (alt) { n *= 2; if (n > 9) n -= 9; }
		sum += n; alt = !alt;
	}
	const cd = (10 - (sum % 10)) % 10;
	return String(cd);
}

function hmacSha256Hex(message, key) {
	const h = crypto.createHmac('sha256', key);
	h.update(message, 'utf8');
	return h.digest('hex');
}

export function fieldsTo16DigitCode(fields, { codeVersion, codeSecret }) {
	const version = codeVersion || 'V1';
	const secret = codeSecret || 'TEMARI_V1';
	const canonical = version + '|' + canonicalizeFields(fields);
	const hex = hmacSha256Hex(canonical, secret);
	const bigInt = BigInt('0x' + hex);
	const mod = (10n ** 15n);
	const code15 = (bigInt % mod).toString().padStart(15, '0');
	const code16 = code15 + luhnCheckDigit(code15);
	return code16;
}

export function verifyCode16ForFields(fields, code16, cfg) {
	if (!/^[0-9]{16}$/.test(code16)) return false;
	const body = code16.slice(0, 15);
	const check = code16.slice(15);
	if (luhnCheckDigit(body) !== check) return false;
	const expected = fieldsTo16DigitCode(fields, cfg);
	return expected === code16;
}


