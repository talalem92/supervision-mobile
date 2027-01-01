import { createRequire } from "module";
// src/data/mobile/seal.ts
function toBase64(bytes) {
	let text = "";
	for (let i = 0; i < bytes.length; i += 32768) text += String.fromCharCode(...Array.from(bytes.subarray(i, i + 32768)));
	return btoa(text);
}
function fromBase64(text) {
	const raw = atob(text);
	const bytes = new Uint8Array(raw.length);
	for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
	return bytes;
}
var hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
/** A new random secret: 43 characters that can stand in a link. */
function newSecret() {
	return toBase64(crypto.getRandomValues(/* @__PURE__ */ new Uint8Array(32))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function sha256Hex(text) {
	return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))));
}
async function phoneKeys(secret) {
	const root = await crypto.subtle.importKey("raw", fromBase64(secret.replace(/-/g, "+").replace(/_/g, "/") + "="), "HKDF", false, ["deriveBits", "deriveKey"]);
	const how = (info) => ({
		name: "HKDF",
		hash: "SHA-256",
		salt: /* @__PURE__ */ new Uint8Array(32),
		info: new TextEncoder().encode(info)
	});
	return {
		token: hex(new Uint8Array(await crypto.subtle.deriveBits(how("supervision-mobile token"), root, 256))),
		data: await crypto.subtle.deriveKey(how("supervision-mobile data"), root, {
			name: "AES-GCM",
			length: 256
		}, false, ["encrypt", "decrypt"])
	};
}
/** Encrypts: a fresh 12-byte nonce, then the sealed bytes, as base64. */
async function seal(plain, key) {
	const nonce = crypto.getRandomValues(/* @__PURE__ */ new Uint8Array(12));
	const sealed = new Uint8Array(await crypto.subtle.encrypt({
		name: "AES-GCM",
		iv: nonce
	}, key, plain));
	const all = new Uint8Array(12 + sealed.length);
	all.set(nonce);
	all.set(sealed, 12);
	return toBase64(all);
}
/** Opens what seal() made; throws when the key is another one or a byte was changed. */
async function open(body, key) {
	const all = fromBase64(body);
	return new Uint8Array(await crypto.subtle.decrypt({
		name: "AES-GCM",
		iv: all.subarray(0, 12)
	}, key, all.subarray(12)));
}
// node_modules/fflate/esm/index.mjs
var require = createRequire("/");
var _a;
try {
	_a = require("worker_threads"), _a.Worker, _a.isMarkedAsUntransferable;
} catch (e) {}
var u8 = Uint8Array;
var u16 = Uint16Array;
var i32 = Int32Array;
var fleb = new u8([
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	0,
	1,
	1,
	1,
	1,
	2,
	2,
	2,
	2,
	3,
	3,
	3,
	3,
	4,
	4,
	4,
	4,
	5,
	5,
	5,
	5,
	0,
	0,
	0,
	0
]);
var fdeb = new u8([
	0,
	0,
	0,
	0,
	1,
	1,
	2,
	2,
	3,
	3,
	4,
	4,
	5,
	5,
	6,
	6,
	7,
	7,
	8,
	8,
	9,
	9,
	10,
	10,
	11,
	11,
	12,
	12,
	13,
	13,
	0,
	0
]);
var clim = new u8([
	16,
	17,
	18,
	0,
	8,
	7,
	9,
	6,
	10,
	5,
	11,
	4,
	12,
	3,
	13,
	2,
	14,
	1,
	15
]);
var freb = function(eb, start) {
	var b = new u16(31);
	for (var i = 0; i < 31; ++i) b[i] = start += 1 << eb[i - 1];
	var r = new i32(b[30]);
	for (var i = 1; i < 30; ++i) for (var j = b[i]; j < b[i + 1]; ++j) r[j] = j - b[i] << 5 | i;
	return {
		b,
		r
	};
};
var _a = freb(fleb, 2);
var fl = _a.b;
var revfl = _a.r;
fl[28] = 258, revfl[258] = 28;
var _b = freb(fdeb, 0);
var fd = _b.b;
var revfd = _b.r;
var rev = new u16(32768);
for (var i = 0; i < 32768; ++i) {
	var x = (i & 43690) >> 1 | (i & 21845) << 1;
	x = (x & 52428) >> 2 | (x & 13107) << 2;
	x = (x & 61680) >> 4 | (x & 3855) << 4;
	rev[i] = ((x & 65280) >> 8 | (x & 255) << 8) >> 1;
}
var hMap = (function(cd, mb, r) {
	var s = cd.length;
	var i = 0;
	var l = new u16(mb);
	for (; i < s; ++i) if (cd[i]) ++l[cd[i] - 1];
	var le = new u16(mb);
	for (i = 1; i < mb; ++i) le[i] = le[i - 1] + l[i - 1] << 1;
	var co;
	if (r) {
		co = new u16(1 << mb);
		var rvb = 15 - mb;
		for (i = 0; i < s; ++i) if (cd[i]) {
			var sv = i << 4 | cd[i];
			var r_1 = mb - cd[i];
			var v = le[cd[i] - 1]++ << r_1;
			for (var m = v | (1 << r_1) - 1; v <= m; ++v) co[rev[v] >> rvb] = sv;
		}
	} else {
		co = new u16(s);
		for (i = 0; i < s; ++i) if (cd[i]) co[i] = rev[le[cd[i] - 1]++] >> 15 - cd[i];
	}
	return co;
});
var flt = new u8(288);
for (var i = 0; i < 144; ++i) flt[i] = 8;
for (var i = 144; i < 256; ++i) flt[i] = 9;
for (var i = 256; i < 280; ++i) flt[i] = 7;
for (var i = 280; i < 288; ++i) flt[i] = 8;
var fdt = new u8(32);
for (var i = 0; i < 32; ++i) fdt[i] = 5;
var flm = /*#__PURE__*/ hMap(flt, 9, 0);
var flrm = /*#__PURE__*/ hMap(flt, 9, 1);
var fdm = /*#__PURE__*/ hMap(fdt, 5, 0);
var fdrm = /*#__PURE__*/ hMap(fdt, 5, 1);
var max = function(a) {
	var m = a[0];
	for (var i = 1; i < a.length; ++i) if (a[i] > m) m = a[i];
	return m;
};
var bits = function(d, p, m) {
	var o = p / 8 | 0;
	return (d[o] | d[o + 1] << 8) >> (p & 7) & m;
};
var bits16 = function(d, p) {
	var o = p / 8 | 0;
	return (d[o] | d[o + 1] << 8 | d[o + 2] << 16) >> (p & 7);
};
var shft = function(p) {
	return (p + 7) / 8 | 0;
};
var slc = function(v, s, e) {
	if (s == null || s < 0) s = 0;
	if (e == null || e > v.length) e = v.length;
	return new u8(v.subarray(s, e));
};
var ec = [
	"unexpected EOF",
	"invalid block type",
	"invalid length/literal",
	"invalid distance",
	"stream finished",
	"no stream handler",
	,
	"no callback",
	"invalid UTF-8 data",
	"extra field too long",
	"date not in range 1980-2099",
	"filename too long",
	"stream finishing",
	"invalid zip data"
];
var err = function(ind, msg, nt) {
	var e = new Error(msg || ec[ind]);
	e.code = ind;
	if (Error.captureStackTrace) Error.captureStackTrace(e, err);
	if (!nt) throw e;
	return e;
};
var inflt = function(dat, st, buf, dict) {
	var sl = dat.length, dl = dict ? dict.length : 0;
	if (!sl || st.f && !st.l) return buf || new u8(0);
	var noBuf = !buf;
	var resize = noBuf || st.i != 2;
	var noSt = st.i;
	if (noBuf) buf = new u8(sl * 3);
	var cbuf = function(l) {
		var bl = buf.length;
		if (l > bl) {
			var nbuf = new u8(Math.max(bl * 2, l));
			nbuf.set(buf);
			buf = nbuf;
		}
	};
	var final = st.f || 0, pos = st.p || 0, bt = st.b || 0, lm = st.l, dm = st.d, lbt = st.m, dbt = st.n;
	var tbts = sl * 8;
	do {
		if (!lm) {
			final = bits(dat, pos, 1);
			var type = bits(dat, pos + 1, 3);
			pos += 3;
			if (!type) {
				var s = shft(pos) + 4, l = dat[s - 4] | dat[s - 3] << 8, t = s + l;
				if (t > sl) {
					if (noSt) err(0);
					break;
				}
				if (resize) cbuf(bt + l);
				buf.set(dat.subarray(s, t), bt);
				st.b = bt += l, st.p = pos = t * 8, st.f = final;
				continue;
			} else if (type == 1) lm = flrm, dm = fdrm, lbt = 9, dbt = 5;
			else if (type == 2) {
				var hLit = bits(dat, pos, 31) + 257, hcLen = bits(dat, pos + 10, 15) + 4;
				var tl = hLit + bits(dat, pos + 5, 31) + 1;
				pos += 14;
				var ldt = new u8(tl);
				var clt = new u8(19);
				for (var i = 0; i < hcLen; ++i) clt[clim[i]] = bits(dat, pos + i * 3, 7);
				pos += hcLen * 3;
				var clb = max(clt), clbmsk = (1 << clb) - 1;
				var clm = hMap(clt, clb, 1);
				for (var i = 0; i < tl;) {
					var r = clm[bits(dat, pos, clbmsk)];
					pos += r & 15;
					var s = r >> 4;
					if (s < 16) ldt[i++] = s;
					else {
						var c = 0, n = 0;
						if (s == 16) n = 3 + bits(dat, pos, 3), pos += 2, c = ldt[i - 1];
						else if (s == 17) n = 3 + bits(dat, pos, 7), pos += 3;
						else if (s == 18) n = 11 + bits(dat, pos, 127), pos += 7;
						while (n--) ldt[i++] = c;
					}
				}
				var lt = ldt.subarray(0, hLit), dt = ldt.subarray(hLit);
				lbt = max(lt);
				dbt = max(dt);
				lm = hMap(lt, lbt, 1);
				dm = hMap(dt, dbt, 1);
			} else err(1);
			if (pos > tbts) {
				if (noSt) err(0);
				break;
			}
		}
		if (resize) cbuf(bt + 131072);
		var lms = (1 << lbt) - 1, dms = (1 << dbt) - 1;
		var lpos = pos;
		for (;; lpos = pos) {
			var c = lm[bits16(dat, pos) & lms], sym = c >> 4;
			pos += c & 15;
			if (pos > tbts) {
				if (noSt) err(0);
				break;
			}
			if (!c) err(2);
			if (sym < 256) buf[bt++] = sym;
			else if (sym == 256) {
				lpos = pos, lm = null;
				break;
			} else {
				var add = sym - 254;
				if (sym > 264) {
					var i = sym - 257, b = fleb[i];
					add = bits(dat, pos, (1 << b) - 1) + fl[i];
					pos += b;
				}
				var d = dm[bits16(dat, pos) & dms], dsym = d >> 4;
				if (!d) err(3);
				pos += d & 15;
				var dt = fd[dsym];
				if (dsym > 3) {
					var b = fdeb[dsym];
					dt += bits16(dat, pos) & (1 << b) - 1, pos += b;
				}
				if (pos > tbts) {
					if (noSt) err(0);
					break;
				}
				if (resize) cbuf(bt + 131072);
				var end = bt + add;
				if (bt < dt) {
					var shift = dl - dt, dend = Math.min(dt, end);
					if (shift + bt < 0) err(3);
					for (; bt < dend; ++bt) buf[bt] = dict[shift + bt];
				}
				for (; bt < end; ++bt) buf[bt] = buf[bt - dt];
			}
		}
		st.l = lm, st.p = lpos, st.b = bt, st.f = final;
		if (lm) final = 1, st.m = lbt, st.d = dm, st.n = dbt;
	} while (!final);
	return bt != buf.length && noBuf ? slc(buf, 0, bt) : buf.subarray(0, bt);
};
var wbits = function(d, p, v) {
	v <<= p & 7;
	var o = p / 8 | 0;
	d[o] |= v;
	d[o + 1] |= v >> 8;
};
var wbits16 = function(d, p, v) {
	v <<= p & 7;
	var o = p / 8 | 0;
	d[o] |= v;
	d[o + 1] |= v >> 8;
	d[o + 2] |= v >> 16;
};
var hTree = function(d, mb) {
	var t = [];
	for (var i = 0; i < d.length; ++i) if (d[i]) t.push({
		s: i,
		f: d[i]
	});
	var s = t.length;
	var t2 = t.slice();
	if (!s) return {
		t: et,
		l: 0
	};
	if (s == 1) {
		var v = new u8(t[0].s + 1);
		v[t[0].s] = 1;
		return {
			t: v,
			l: 1
		};
	}
	t.sort(function(a, b) {
		return a.f - b.f;
	});
	t.push({
		s: -1,
		f: 25001
	});
	var l = t[0], r = t[1], i0 = 0, i1 = 1, i2 = 2;
	t[0] = {
		s: -1,
		f: l.f + r.f,
		l,
		r
	};
	while (i1 != s - 1) {
		l = t[t[i0].f < t[i2].f ? i0++ : i2++];
		r = t[i0 != i1 && t[i0].f < t[i2].f ? i0++ : i2++];
		t[i1++] = {
			s: -1,
			f: l.f + r.f,
			l,
			r
		};
	}
	var maxSym = t2[0].s;
	for (var i = 1; i < s; ++i) if (t2[i].s > maxSym) maxSym = t2[i].s;
	var tr = new u16(maxSym + 1);
	var mbt = ln(t[i1 - 1], tr, 0);
	if (mbt > mb) {
		var i = 0, dt = 0;
		var lft = mbt - mb, cst = 1 << lft;
		t2.sort(function(a, b) {
			return tr[b.s] - tr[a.s] || a.f - b.f;
		});
		for (; i < s; ++i) {
			var i2_1 = t2[i].s;
			if (tr[i2_1] > mb) {
				dt += cst - (1 << mbt - tr[i2_1]);
				tr[i2_1] = mb;
			} else break;
		}
		dt >>= lft;
		while (dt > 0) {
			var i2_2 = t2[i].s;
			if (tr[i2_2] < mb) dt -= 1 << mb - tr[i2_2]++ - 1;
			else ++i;
		}
		for (; i >= 0 && dt; --i) {
			var i2_3 = t2[i].s;
			if (tr[i2_3] == mb) {
				--tr[i2_3];
				++dt;
			}
		}
		mbt = mb;
	}
	return {
		t: new u8(tr),
		l: mbt
	};
};
var ln = function(n, l, d) {
	return n.s == -1 ? Math.max(ln(n.l, l, d + 1), ln(n.r, l, d + 1)) : l[n.s] = d;
};
var lc = function(c) {
	var s = c.length;
	while (s && !c[--s]);
	var cl = new u16(++s);
	var cli = 0, cln = c[0], cls = 1;
	var w = function(v) {
		cl[cli++] = v;
	};
	for (var i = 1; i <= s; ++i) if (c[i] == cln && i != s) ++cls;
	else {
		if (!cln && cls > 2) {
			for (; cls > 138; cls -= 138) w(32754);
			if (cls > 2) {
				w(cls > 10 ? cls - 11 << 5 | 28690 : cls - 3 << 5 | 12305);
				cls = 0;
			}
		} else if (cls > 3) {
			w(cln), --cls;
			for (; cls > 6; cls -= 6) w(8304);
			if (cls > 2) w(cls - 3 << 5 | 8208), cls = 0;
		}
		while (cls--) w(cln);
		cls = 1;
		cln = c[i];
	}
	return {
		c: cl.subarray(0, cli),
		n: s
	};
};
var clen = function(cf, cl) {
	var l = 0;
	for (var i = 0; i < cl.length; ++i) l += cf[i] * cl[i];
	return l;
};
var wfblk = function(out, pos, dat) {
	var s = dat.length;
	var o = shft(pos + 2);
	out[o] = s & 255;
	out[o + 1] = s >> 8;
	out[o + 2] = out[o] ^ 255;
	out[o + 3] = out[o + 1] ^ 255;
	for (var i = 0; i < s; ++i) out[o + i + 4] = dat[i];
	return (o + 4 + s) * 8;
};
var wblk = function(dat, out, final, syms, lf, df, eb, li, bs, bl, p) {
	wbits(out, p++, final);
	++lf[256];
	var _a = hTree(lf, 15), dlt = _a.t, mlb = _a.l;
	var _b = hTree(df, 15), ddt = _b.t, mdb = _b.l;
	var _c = lc(dlt), lclt = _c.c, nlc = _c.n;
	var _d = lc(ddt), lcdt = _d.c, ndc = _d.n;
	var lcfreq = new u16(19);
	for (var i = 0; i < lclt.length; ++i) ++lcfreq[lclt[i] & 31];
	for (var i = 0; i < lcdt.length; ++i) ++lcfreq[lcdt[i] & 31];
	var _e = hTree(lcfreq, 7), lct = _e.t, mlcb = _e.l;
	var nlcc = 19;
	for (; nlcc > 4 && !lct[clim[nlcc - 1]]; --nlcc);
	var flen = bl + 5 << 3;
	var ftlen = clen(lf, flt) + clen(df, fdt) + eb;
	var dtlen = clen(lf, dlt) + clen(df, ddt) + eb + 14 + 3 * nlcc + clen(lcfreq, lct) + 2 * lcfreq[16] + 3 * lcfreq[17] + 7 * lcfreq[18];
	if (bs >= 0 && flen <= ftlen && flen <= dtlen) return wfblk(out, p, dat.subarray(bs, bs + bl));
	var lm, ll, dm, dl;
	wbits(out, p, 1 + (dtlen < ftlen)), p += 2;
	if (dtlen < ftlen) {
		lm = hMap(dlt, mlb, 0), ll = dlt, dm = hMap(ddt, mdb, 0), dl = ddt;
		var llm = hMap(lct, mlcb, 0);
		wbits(out, p, nlc - 257);
		wbits(out, p + 5, ndc - 1);
		wbits(out, p + 10, nlcc - 4);
		p += 14;
		for (var i = 0; i < nlcc; ++i) wbits(out, p + 3 * i, lct[clim[i]]);
		p += 3 * nlcc;
		var lcts = [lclt, lcdt];
		for (var it = 0; it < 2; ++it) {
			var clct = lcts[it];
			for (var i = 0; i < clct.length; ++i) {
				var len = clct[i] & 31;
				wbits(out, p, llm[len]), p += lct[len];
				if (len > 15) wbits(out, p, clct[i] >> 5 & 127), p += clct[i] >> 12;
			}
		}
	} else lm = flm, ll = flt, dm = fdm, dl = fdt;
	for (var i = 0; i < li; ++i) {
		var sym = syms[i];
		if (sym > 255) {
			var len = sym >> 18 & 31;
			wbits16(out, p, lm[len + 257]), p += ll[len + 257];
			if (len > 7) wbits(out, p, sym >> 23 & 31), p += fleb[len];
			var dst = sym & 31;
			wbits16(out, p, dm[dst]), p += dl[dst];
			if (dst > 3) wbits16(out, p, sym >> 5 & 8191), p += fdeb[dst];
		} else wbits16(out, p, lm[sym]), p += ll[sym];
	}
	wbits16(out, p, lm[256]);
	return p + ll[256];
};
var deo = /*#__PURE__*/ new i32([
	65540,
	131080,
	131088,
	131104,
	262176,
	1048704,
	1048832,
	2114560,
	2117632
]);
var et = /*#__PURE__*/ new u8(0);
var dflt = function(dat, lvl, plvl, pre, post, st) {
	var s = st.z || dat.length;
	var o = new u8(pre + s + 5 * (1 + Math.ceil(s / 7e3)) + post);
	var w = o.subarray(pre, o.length - post);
	var lst = st.l;
	var pos = (st.r || 0) & 7;
	if (lvl) {
		if (pos) w[0] = st.r >> 3;
		var opt = deo[lvl - 1];
		var n = opt >> 13, c = opt & 8191;
		var msk_1 = (1 << plvl) - 1;
		var prev = st.p || new u16(32768), head = st.h || new u16(msk_1 + 1);
		var bs1_1 = Math.ceil(plvl / 3), bs2_1 = 2 * bs1_1;
		var hsh = function(i) {
			return (dat[i] ^ dat[i + 1] << bs1_1 ^ dat[i + 2] << bs2_1) & msk_1;
		};
		var syms = new i32(25e3);
		var lf = new u16(288), df = new u16(32);
		var lc_1 = 0, eb = 0, i = st.i || 0, li = 0, wi = st.w || 0, bs = 0;
		for (; i + 2 < s; ++i) {
			var hv = hsh(i);
			var imod = i & 32767, pimod = head[hv];
			prev[imod] = pimod;
			head[hv] = imod;
			if (wi <= i) {
				var rem = s - i;
				if ((lc_1 > 7e3 || li > 24576) && (rem > 423 || !lst)) {
					pos = wblk(dat, w, 0, syms, lf, df, eb, li, bs, i - bs, pos);
					li = lc_1 = eb = 0, bs = i;
					for (var j = 0; j < 286; ++j) lf[j] = 0;
					for (var j = 0; j < 30; ++j) df[j] = 0;
				}
				var l = 2, d = 0, ch_1 = c, dif = imod - pimod & 32767;
				if (rem > 2 && hv == hsh(i - dif)) {
					var maxn = Math.min(n, rem) - 1;
					var maxd = Math.min(32767, i);
					var ml = Math.min(258, rem);
					while (dif <= maxd && --ch_1 && imod != pimod) {
						if (dat[i + l] == dat[i + l - dif]) {
							var nl = 0;
							for (; nl < ml && dat[i + nl] == dat[i + nl - dif]; ++nl);
							if (nl > l) {
								l = nl, d = dif;
								if (nl > maxn) break;
								var mmd = Math.min(dif, nl - 2);
								var md = 0;
								for (var j = 0; j < mmd; ++j) {
									var ti = i - dif + j & 32767;
									var cd = ti - prev[ti] & 32767;
									if (cd > md) md = cd, pimod = ti;
								}
							}
						}
						imod = pimod, pimod = prev[imod];
						dif += imod - pimod & 32767;
					}
				}
				if (d) {
					syms[li++] = 268435456 | revfl[l] << 18 | revfd[d];
					var lin = revfl[l] & 31, din = revfd[d] & 31;
					eb += fleb[lin] + fdeb[din];
					++lf[257 + lin];
					++df[din];
					wi = i + l;
					++lc_1;
				} else {
					syms[li++] = dat[i];
					++lf[dat[i]];
				}
			}
		}
		for (i = Math.max(i, wi); i < s; ++i) {
			syms[li++] = dat[i];
			++lf[dat[i]];
		}
		pos = wblk(dat, w, lst, syms, lf, df, eb, li, bs, i - bs, pos);
		if (!lst) {
			st.r = pos & 7 | w[pos / 8 | 0] << 3;
			pos -= 7;
			st.h = head, st.p = prev, st.i = i, st.w = wi;
		}
	} else {
		for (var i = st.w || 0; i < s + lst; i += 65535) {
			var e = i + 65535;
			if (e >= s) {
				w[pos / 8 | 0] = lst;
				e = s;
			}
			pos = wfblk(w, pos + 1, dat.subarray(i, e));
		}
		st.i = s;
	}
	return slc(o, 0, pre + shft(pos) + post);
};
var crct = /*#__PURE__*/ (function() {
	var t = /* @__PURE__ */ new Int32Array(256);
	for (var i = 0; i < 256; ++i) {
		var c = i, k = 9;
		while (--k) c = (c & 1 && -306674912) ^ c >>> 1;
		t[i] = c;
	}
	return t;
})();
var crc = function() {
	var c = -1;
	return {
		p: function(d) {
			var cr = c;
			for (var i = 0; i < d.length; ++i) cr = crct[cr & 255 ^ d[i]] ^ cr >>> 8;
			c = cr;
		},
		d: function() {
			return ~c;
		}
	};
};
var dopt = function(dat, opt, pre, post, st) {
	if (!st) {
		st = { l: 1 };
		if (opt.dictionary) {
			var dict = opt.dictionary.subarray(-32768);
			var newDat = new u8(dict.length + dat.length);
			newDat.set(dict);
			newDat.set(dat, dict.length);
			dat = newDat;
			st.w = dict.length;
		}
	}
	return dflt(dat, opt.level == null ? 6 : opt.level, opt.mem == null ? st.l ? Math.ceil(Math.max(8, Math.min(13, Math.log(dat.length))) * 1.5) : 20 : 12 + opt.mem, pre, post, st);
};
var mrg = function(a, b) {
	var o = {};
	for (var k in a) o[k] = a[k];
	for (var k in b) o[k] = b[k];
	return o;
};
var b2 = function(d, b) {
	return d[b] | d[b + 1] << 8;
};
var b4 = function(d, b) {
	return (d[b] | d[b + 1] << 8 | d[b + 2] << 16 | d[b + 3] << 24) >>> 0;
};
var b8 = function(d, b) {
	return b4(d, b) + b4(d, b + 4) * 4294967296;
};
var wbytes = function(d, b, v) {
	for (; v; ++b) d[b] = v, v >>>= 8;
};
var gzh = function(c, o) {
	var fn = o.filename;
	c[0] = 31, c[1] = 139, c[2] = 8, c[8] = o.level < 2 ? 4 : o.level == 9 ? 2 : 0, c[9] = 3;
	if (o.mtime != 0) wbytes(c, 4, Math.floor(new Date(o.mtime || Date.now()) / 1e3));
	if (fn) {
		c[3] = 8;
		for (var i = 0; i <= fn.length; ++i) c[i + 10] = fn.charCodeAt(i);
	}
};
var gzs = function(d) {
	if (d[0] != 31 || d[1] != 139 || d[2] != 8) err(6, "invalid gzip data");
	var flg = d[3];
	var st = 10;
	if (flg & 4) st += (d[10] | d[11] << 8) + 2;
	for (var zs = (flg >> 3 & 1) + (flg >> 4 & 1); zs > 0; zs -= !d[st++]);
	return st + (flg & 2);
};
var gzl = function(d) {
	var l = d.length;
	return (d[l - 4] | d[l - 3] << 8 | d[l - 2] << 16 | d[l - 1] << 24) >>> 0;
};
var gzhl = function(o) {
	return 10 + (o.filename ? o.filename.length + 1 : 0);
};
/**
* Compresses data with DEFLATE without any wrapper
* @param data The data to compress
* @param opts The compression options
* @returns The deflated version of the data
*/
function deflateSync(data, opts) {
	return dopt(data, opts || {}, 0, 0);
}
function inflateSync(data, opts) {
	return inflt(data, { i: 2 }, opts && opts.out, opts && opts.dictionary);
}
/**
* Compresses data with GZIP
* @param data The data to compress
* @param opts The compression options
* @returns The gzipped version of the data
*/
function gzipSync(data, opts) {
	if (!opts) opts = {};
	var c = crc(), l = data.length;
	c.p(data);
	var d = dopt(data, opts, gzhl(opts), 8), s = d.length;
	return gzh(d, opts), wbytes(d, s - 8, c.d()), wbytes(d, s - 4, l), d;
}
function gunzipSync(data, opts) {
	var st = gzs(data);
	if (st + 8 > data.length) err(6, "invalid gzip data");
	return inflt(data.subarray(st, -8), { i: 2 }, opts && opts.out || new u8(gzl(data)), opts && opts.dictionary);
}
var fltn = function(d, p, t, o) {
	for (var k in d) {
		var val = d[k], n = p + k, op = o;
		if (Array.isArray(val)) op = mrg(o, val[1]), val = val[0];
		if (ArrayBuffer.isView(val)) t[n] = [val, op];
		else {
			t[n += "/"] = [new u8(0), op];
			fltn(val, n, t, o);
		}
	}
};
var te = typeof TextEncoder != "undefined" && /*#__PURE__*/ new TextEncoder();
var td = typeof TextDecoder != "undefined" && /*#__PURE__*/ new TextDecoder();
try {
	td.decode(et, { stream: true });
} catch (e) {}
var dutf8 = function(d) {
	for (var r = "", i = 0;;) {
		var c = d[i++];
		var eb = (c > 127) + (c > 223) + (c > 239);
		if (i + eb > d.length) return {
			s: r,
			r: slc(d, i - 1)
		};
		if (!eb) r += String.fromCharCode(c);
		else if (eb == 3) c = ((c & 15) << 18 | (d[i++] & 63) << 12 | (d[i++] & 63) << 6 | d[i++] & 63) - 65536, r += String.fromCharCode(55296 | c >> 10, 56320 | c & 1023);
		else if (eb & 1) r += String.fromCharCode((c & 31) << 6 | d[i++] & 63);
		else r += String.fromCharCode((c & 15) << 12 | (d[i++] & 63) << 6 | d[i++] & 63);
	}
};
/**
* Converts a string into a Uint8Array for use with compression/decompression methods
* @param str The string to encode
* @param latin1 Whether or not to interpret the data as Latin-1. This should
*               not need to be true unless decoding a binary string.
* @returns The string encoded in UTF-8/Latin-1 binary
*/
function strToU8(str, latin1) {
	if (latin1) {
		var ar_1 = new u8(str.length);
		for (var i = 0; i < str.length; ++i) ar_1[i] = str.charCodeAt(i);
		return ar_1;
	}
	if (te) return te.encode(str);
	var l = str.length;
	var ar = new u8(str.length + (str.length >> 1));
	var ai = 0;
	var w = function(v) {
		ar[ai++] = v;
	};
	for (var i = 0; i < l; ++i) {
		if (ai + 5 > ar.length) {
			var n = new u8(ai + 8 + (l - i << 1));
			n.set(ar);
			ar = n;
		}
		var c = str.charCodeAt(i);
		if (c < 128 || latin1) w(c);
		else if (c < 2048) w(192 | c >> 6), w(128 | c & 63);
		else if (c > 55295 && c < 57344) c = 65536 + (c & 1047552) | str.charCodeAt(++i) & 1023, w(240 | c >> 18), w(128 | c >> 12 & 63), w(128 | c >> 6 & 63), w(128 | c & 63);
		else w(224 | c >> 12), w(128 | c >> 6 & 63), w(128 | c & 63);
	}
	return slc(ar, 0, ai);
}
/**
* Converts a Uint8Array to a string
* @param dat The data to decode to string
* @param latin1 Whether or not to interpret the data as Latin-1. This should
*               not need to be true unless encoding to binary string.
* @returns The original UTF-8/Latin-1 string
*/
function strFromU8(dat, latin1) {
	if (latin1) {
		var r = "";
		for (var i = 0; i < dat.length; i += 16384) r += String.fromCharCode.apply(null, dat.subarray(i, i + 16384));
		return r;
	} else if (td) return td.decode(dat);
	else {
		var _a = dutf8(dat), s = _a.s, r = _a.r;
		if (r.length) err(8);
		return s;
	}
}
var slzh = function(d, b) {
	return b + 30 + b2(d, b + 26) + b2(d, b + 28);
};
var zh = function(d, b, z) {
	var fnl = b2(d, b + 28), efl = b2(d, b + 30), fn = strFromU8(d.subarray(b + 46, b + 46 + fnl), !(b2(d, b + 8) & 2048)), es = b + 46 + fnl;
	var _a = z64hs(d, es, efl, z, b4(d, b + 20), b4(d, b + 24), b4(d, b + 42)), sc = _a[0], su = _a[1], off = _a[2];
	return [
		b2(d, b + 10),
		sc,
		su,
		fn,
		es + efl + b2(d, b + 32),
		off
	];
};
var z64hs = function(d, b, l, z, sc, su, off) {
	var nsc = sc == 4294967295, nsu = su == 4294967295, noff = off == 4294967295, e = b + l;
	var nf = nsc + nsu + noff;
	if (z && nf) {
		for (; b + 4 < e; b += 4 + b2(d, b + 2)) if (b2(d, b) == 1) return [
			nsc ? b8(d, b + 4 + 8 * nsu) : sc,
			nsu ? b8(d, b + 4) : su,
			noff ? b8(d, b + 4 + 8 * (nsu + nsc)) : off,
			1
		];
		if (z < 2) err(13);
	}
	return [
		sc,
		su,
		off,
		0
	];
};
var exfl = function(ex) {
	var le = 0;
	if (ex) for (var k in ex) {
		var l = ex[k].length;
		if (l > 65535) err(9);
		le += l + 4;
	}
	return le;
};
var wzh = function(d, b, f, fn, u, c, ce, co) {
	var fl = fn.length, ex = f.extra, col = co && co.length;
	var exl = exfl(ex);
	wbytes(d, b, ce != null ? 33639248 : 67324752), b += 4;
	if (ce != null) d[b++] = 20, d[b++] = f.os;
	d[b] = 20, b += 2;
	d[b++] = f.flag << 1 | (c < 0 && 8), d[b++] = u && 8;
	d[b++] = f.compression & 255, d[b++] = f.compression >> 8;
	var dt = new Date(f.mtime == null ? Date.now() : f.mtime), y = dt.getFullYear() - 1980;
	if (y < 0 || y > 119) err(10);
	wbytes(d, b, y << 25 | dt.getMonth() + 1 << 21 | dt.getDate() << 16 | dt.getHours() << 11 | dt.getMinutes() << 5 | dt.getSeconds() >> 1), b += 4;
	if (c != -1) {
		wbytes(d, b, f.crc);
		wbytes(d, b + 4, c < 0 ? -c - 2 : c);
		wbytes(d, b + 8, f.size);
	}
	wbytes(d, b + 12, fl);
	wbytes(d, b + 14, exl), b += 16;
	if (ce != null) {
		wbytes(d, b, col);
		wbytes(d, b + 6, f.attrs);
		wbytes(d, b + 10, ce), b += 14;
	}
	d.set(fn, b);
	b += fl;
	if (exl) for (var k in ex) {
		var exf = ex[k], l = exf.length;
		wbytes(d, b, +k);
		wbytes(d, b + 2, l);
		d.set(exf, b + 4), b += 4 + l;
	}
	if (col) d.set(co, b), b += col;
	return b;
};
var wzf = function(o, b, c, d, e) {
	wbytes(o, b, 101010256);
	wbytes(o, b + 8, c);
	wbytes(o, b + 10, c);
	wbytes(o, b + 12, d);
	wbytes(o, b + 16, e);
};
/**
* Synchronously creates a ZIP file. Prefer using `zip` for better performance
* with more than one file.
* @param data The directory structure for the ZIP archive
* @param opts The main options, merged with per-file options
* @returns The generated ZIP archive
*/
function zipSync(data, opts) {
	if (!opts) opts = {};
	var r = {};
	var files = [];
	fltn(data, "", r, opts);
	var o = 0;
	var tot = 0;
	for (var fn in r) {
		var _a = r[fn], file = _a[0], p = _a[1];
		var compression = p.level == 0 ? 0 : 8;
		var f = strToU8(fn), s = f.length;
		var com = p.comment, m = com && strToU8(com), ms = m && m.length;
		var exl = exfl(p.extra);
		if (s > 65535) err(11);
		var d = compression ? deflateSync(file, p) : file, l = d.length;
		var c = crc();
		c.p(file);
		files.push(mrg(p, {
			size: file.length,
			crc: c.d(),
			c: d,
			f,
			m,
			u: s != fn.length || m && com.length != ms,
			o,
			compression
		}));
		o += 30 + s + exl + l;
		tot += 76 + 2 * (s + exl) + (ms || 0) + l;
	}
	var out = new u8(tot + 22), oe = o, cdl = tot - o;
	for (var i = 0; i < files.length; ++i) {
		var f = files[i];
		wzh(out, f.o, f, f.f, f.u, f.c.length);
		var badd = 30 + f.f.length + exfl(f.extra);
		out.set(f.c, f.o + badd);
		wzh(out, o, f, f.f, f.u, f.c.length, f.o, f.m), o += 16 + badd + (f.m ? f.m.length : 0);
	}
	wzf(out, o, files.length, cdl, oe);
	return out;
}
/**
* Synchronously decompresses a ZIP archive. Prefer using `unzip` for better
* performance with more than one file.
* @param data The raw compressed ZIP file
* @param opts The ZIP extraction options
* @returns The decompressed files
*/
function unzipSync(data, opts) {
	var files = {};
	var e = data.length - 22;
	for (; b4(data, e) != 101010256; --e) if (!e || data.length - e > 65558) err(13);
	var c = b2(data, e + 8);
	if (!c) return {};
	var o = b4(data, e + 16);
	var z = b4(data, e - 20) == 117853008;
	if (z) {
		var ze = b4(data, e - 12);
		z = b4(data, ze) == 101075792;
		if (z) {
			c = b4(data, ze + 32);
			o = b4(data, ze + 48);
		}
	}
	var fltr = opts && opts.filter;
	for (var i = 0; i < c; ++i) {
		var _a = zh(data, o, z), c_2 = _a[0], sc = _a[1], su = _a[2], fn = _a[3], no = _a[4], off = _a[5], b = slzh(data, off);
		o = no;
		if (!fltr || fltr({
			name: fn,
			size: sc,
			originalSize: su,
			compression: c_2
		})) {
			if (!c_2) files[fn] = slc(data, b, b + sc);
			else if (c_2 == 8) files[fn] = inflateSync(data.subarray(b, b + sc), { out: new u8(su) });
			else err(14, "unknown compression type " + c_2);
		}
	}
	return files;
}
// src/core/model/columns.ts
/**
* The 45 columns of the unified table (the "All Submittals" sheet of the Excel dashboard),
* in the exact order of the Power Query `Cols` list.
*/
var ALL_SUBMITTALS_COLUMNS = [
	"Record",
	"Project Key",
	"Project",
	"Project Code",
	"Contractor",
	"Engineer",
	"Type",
	"Workflow",
	"Transmittal Number",
	"Rev",
	"Subject",
	"Discipline",
	"Received Date",
	"Response Date",
	"Decision",
	"Review Days",
	"Due Date",
	"Next Party",
	"Latest Rev",
	"Data Check",
	"Document Link",
	"Reply Days",
	"On Time",
	"State",
	"State Days",
	"Seq",
	"Planned",
	"Actual",
	"Amount",
	"Contract Value",
	"Approved VO",
	"Revised Value",
	"VO Count",
	"Contract Start",
	"Revised Completion",
	"Time Elapsed",
	"Progress Actual",
	"Progress Planned",
	"Progress Week",
	"Progress Status",
	"Weekly Rows",
	"Latest Issue",
	"Contract Check",
	"File Modified",
	"Refreshed At"
];
/**
* Columns the web adds after the 45 of Excel, for "Sent to" (Office / Client):
*   - `Sent To` on a Submittal row: Office, Client or Office + Client when the engineer sent the
*     item out on the day it was received; "" when it stayed with the engineer;
*   - `Sent To From` on the Project row: the day the rule started in that log (its name lgOutFrom).
* The Excel dashboard has neither, so they are left out of every comparison with Excel.
*/
var WEB_COLUMNS = ["Sent To", "Sent To From"];
/** Every column of a unified row in the web: the 45 of Excel, then the web's own. */
var UNIFIED_COLUMNS = [...ALL_SUBMITTALS_COLUMNS, ...WEB_COLUMNS];
// src/core/model/unified.ts
/** A row with every column null: the `Blank` record of the query. */
function blankRow() {
	const row = {};
	for (const column of UNIFIED_COLUMNS) row[column] = null;
	return row;
}
// src/core/mobile/snapshot.ts
var isNumber = (value) => typeof value === "number" && isFinite(value);
/** The data of the dashboard with everything that does not go to the phone taken out. */
function trimForMobile(data) {
	let total = 0;
	for (const row of data.rows) if (row.Record === "Project" && isNumber(row["Revised Value"])) total += row["Revised Value"];
	const rows = [];
	for (const row of data.rows) {
		if (row.Record === "VO") continue;
		const value = row["Revised Value"];
		const share = isNumber(value) && total > 0 ? value / total : null;
		rows.push({
			...row,
			Amount: null,
			"Contract Value": share,
			"Revised Value": share,
			"Approved VO": share === null ? null : 0,
			"VO Count": 0,
			"Contract Check": ""
		});
	}
	return {
		rows,
		asOf: data.asOf,
		settings: data.settings,
		directory: data.directory,
		ratings: data.ratings,
		actions: data.actions,
		contacts: data.contacts,
		web: data.web,
		handovers: data.handovers,
		locked: data.locked,
		completed: data.completed,
		warnings: data.warnings.filter((warning) => warning.kind !== "inputs"),
		mode: data.mode
	};
}
function packSnapshot(data) {
	const { rows, ...rest } = data;
	const packed = {
		v: 1,
		columns: UNIFIED_COLUMNS,
		rows: rows.map((row) => UNIFIED_COLUMNS.map((column) => row[column] ?? null)),
		rest
	};
	return gzipSync(strToU8(JSON.stringify(packed)));
}
function unpackSnapshot(bytes) {
	const packed = JSON.parse(strFromU8(gunzipSync(bytes)));
	if (packed.v !== 1) throw new Error("This page is older than the figures it was sent. Reload it.");
	const rows = packed.rows.map((values) => {
		const row = blankRow();
		packed.columns.forEach((column, c) => {
			row[column] = values[c];
		});
		return row;
	});
	return {
		...packed.rest,
		rows
	};
}
// src/core/engine/types.ts
var DEFAULT_SETTINGS = {
	sTarget: .9,
	sDueSoon: 2,
	sWatchOver: 3,
	sActOver: 5,
	sActAge: 7,
	sActRate: .75,
	sContrAlert: 14,
	sWatchIdle: 2,
	sActIdle: 4,
	sMinRep: 5,
	sPgRed: 5,
	sPgAmber: 1,
	sPgStale: 7,
	wResp: .4,
	wIR: .2,
	wDisc: .1,
	wRate: .3,
	kOnFull: .95,
	kOnZero: .6,
	kOnShare: .67,
	kPenOne: 10,
	kPenOld: 15,
	kIrFull: .9,
	kIrZero: .6,
	sWeeklyStart: 46331,
	sWkGrace: 3,
	gradeA: 90,
	gradeB: 80,
	gradeC: 70,
	bonusA: 1,
	bonusB: .75,
	bonusC: .5,
	bonusD: 0
};
var DEFAULT_WEB_SETTINGS = {
	wTime: .4,
	wField: .15,
	wRecord: .15,
	wManager: .3,
	sLateSoft: 2,
	sLateHard: 7,
	sEvalStart: 46327
};
// src/core/transform/mvalue.ts
var MS_PER_DAY$2 = 864e5;
var EXCEL_EPOCH_UTC$2 = Date.UTC(1899, 11, 30);
/** Day serial -> "yyyy-MM-dd" (Date.ToText(d, "yyyy-MM-dd")). */
function serialToIsoDate(serial) {
	return new Date(EXCEL_EPOCH_UTC$2 + Math.floor(serial) * MS_PER_DAY$2).toISOString().slice(0, 10);
}
/** Calendar date -> day serial. */
function dateToSerial(year, month, day) {
	return Math.round((Date.UTC(year, month - 1, day) - EXCEL_EPOCH_UTC$2) / MS_PER_DAY$2);
}
/** Text.From(number): general format with at most 15 significant digits. */
function numberToText(n) {
	if (!Number.isFinite(n)) return String(n);
	const rounded = Number(n.toPrecision(15));
	const text = String(rounded);
	return text.indexOf("e") === -1 ? text : text.replace("e+", "E+").replace("e-", "E-");
}
/** Text.From of a date-formatted cell (the workbook reader yields a date-time; en-US text). */
function dateCellToText(serial) {
	const d = new Date(EXCEL_EPOCH_UTC$2 + Math.round(serial * MS_PER_DAY$2));
	const date = d.getUTCMonth() + 1 + "/" + d.getUTCDate() + "/" + d.getUTCFullYear();
	const h = d.getUTCHours();
	const pad = (v) => v < 10 ? "0" + v : String(v);
	return date + " " + (h % 12 === 0 ? 12 : h % 12) + ":" + pad(d.getUTCMinutes()) + ":" + pad(d.getUTCSeconds()) + " " + (h < 12 ? "AM" : "PM");
}
var CONTROL_CHARS = /[\u0000-\u001F\u007F-\u009F]/g;
var WHITE = "\\t\\n\\v\\f\\r \\u0085\\u00A0\\u1680\\u2000-\\u200A\\u2028\\u2029\\u202F\\u205F\\u3000";
var TRIM = new RegExp("^[" + WHITE + "]+|[" + WHITE + "]+$", "g");
function cleanAndTrim(text) {
	return text.replace(CONTROL_CHARS, "").replace(TRIM, "");
}
/** True when the cell holds a formula error (#N/A, #REF! ...). */
function isErrorCell(cell) {
	return cell !== void 0 && cell.error !== void 0;
}
/**
* ToText = (v) => if v = null then "" else Text.Trim(Text.Clean(Text.From(v)))
* An error cell reads as null (the query wraps field access in `try ... otherwise null`).
*/
function toText(cell) {
	if (!cell || cell.error !== void 0 || cell.value === null) return "";
	const v = cell.value;
	let text;
	if (typeof v === "string") text = v;
	else if (typeof v === "boolean") text = v ? "true" : "false";
	else text = cell.isDate ? dateCellToText(v) : numberToText(v);
	return cleanAndTrim(text);
}
/**
* ToDate = (v) => if v = null or v = "" then null else try Date.From(v) otherwise null
* Returns a day serial. A number is an Excel serial (its date part is kept); text is read as a date.
*/
function toDate(cell) {
	if (!cell || cell.error !== void 0 || cell.value === null || cell.value === "") return null;
	const v = cell.value;
	if (typeof v === "number") return Math.floor(v);
	if (typeof v === "boolean") return null;
	return parseDateText(v);
}
/** Dates typed as text. ISO (yyyy-mm-dd) and day-first d/m/yyyy are read; anything else is not a date. */
function parseDateText(text) {
	const t = text.trim();
	const iso = /^(\d{4})-(\d{1,2})-(\d{1,2})(?:[T ].*)?$/.exec(t);
	if (iso) return validDate(parseInt(iso[1], 10), parseInt(iso[2], 10), parseInt(iso[3], 10));
	const dmy = /^(\d{1,2})[/.-](\d{1,2})[/.-](\d{4})$/.exec(t);
	if (dmy) return validDate(parseInt(dmy[3], 10), parseInt(dmy[2], 10), parseInt(dmy[1], 10));
	return null;
}
function validDate(year, month, day) {
	const d = new Date(Date.UTC(year, month - 1, day));
	if (d.getUTCFullYear() !== year || d.getUTCMonth() !== month - 1 || d.getUTCDate() !== day) return null;
	return dateToSerial(year, month, day);
}
/**
* ToNum = (v) => if v = null or v = "" then null else try Number.From(v) otherwise null
*/
function toNum(cell) {
	if (!cell || cell.error !== void 0 || cell.value === null || cell.value === "") return null;
	const v = cell.value;
	if (typeof v === "number") return v;
	if (typeof v === "boolean") return v ? 1 : 0;
	const t = v.trim();
	if (t === "") return null;
	const percent = /%$/.test(t);
	const body = (percent ? t.slice(0, -1) : t).replace(/,/g, "").trim();
	if (!/^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/.test(body)) return null;
	const n = Number(body);
	if (Number.isNaN(n)) return null;
	return percent ? n / 100 : n;
}
// src/core/xlsx/refs.ts
/** "A" -> 0, "Z" -> 25, "AA" -> 26. */
function columnToIndex(letters) {
	let n = 0;
	for (let i = 0; i < letters.length; i++) n = n * 26 + (letters.charCodeAt(i) - 64);
	return n - 1;
}
/** 0 -> "A", 25 -> "Z", 26 -> "AA". */
function indexToColumn(index) {
	let n = index + 1;
	let out = "";
	while (n > 0) {
		const rem = (n - 1) % 26;
		out = String.fromCharCode(65 + rem) + out;
		n = Math.floor((n - 1) / 26);
	}
	return out;
}
/** Parses "A7:AB2007" or a single cell such as "B1". Absolute markers ($) are ignored. */
function parseRange(ref) {
	const parts = ref.replace(/\$/g, "").split(":");
	const first = /^([A-Z]+)(\d+)$/.exec(parts[0]);
	const last = /^([A-Z]+)(\d+)$/.exec(parts.length > 1 ? parts[1] : parts[0]);
	if (!first || !last) throw new Error("Unreadable cell range: " + ref);
	return {
		c1: columnToIndex(first[1]),
		r1: parseInt(first[2], 10),
		c2: columnToIndex(last[1]),
		r2: parseInt(last[2], 10)
	};
}
// src/core/xlsx/write.ts
/** Rows a pick-list covers, so that rows added later have it too. */
var VALIDATION_LAST_ROW = 3e3;
function validationsXml(validations) {
	if (validations.length === 0) return "";
	const rules = validations.map((v) => {
		const column = indexToColumn(v.column);
		const sqref = `${column}2:${column}${VALIDATION_LAST_ROW}`;
		const texts = (v.prompt ? ` showInputMessage="1" prompt="${escapeXml(v.prompt.slice(0, 250))}"` : "") + ` showErrorMessage="1"` + (v.error ? ` error="${escapeXml(v.error.slice(0, 250))}"` : "");
		if ("any" in v.rule) return `<dataValidation allowBlank="1"${v.prompt ? ` showInputMessage="1" prompt="${escapeXml(v.prompt.slice(0, 250))}"` : ""} sqref="${sqref}"/>`;
		if ("date" in v.rule) return `<dataValidation type="date" operator="greaterThanOrEqual" allowBlank="1"${texts} sqref="${sqref}"><formula1>36526</formula1></dataValidation>`;
		const formula = "list" in v.rule ? "\"" + v.rule.list.join(",") + "\"" : v.rule.listFormula;
		return `<dataValidation type="list"${v.soft ? " errorStyle=\"warning\"" : ""} allowBlank="1"${texts} sqref="${sqref}"><formula1>${escapeXml(formula)}</formula1></dataValidation>`;
	});
	return `<dataValidations count="${rules.length}">${rules.join("")}</dataValidations>`;
}
function escapeXml(text) {
	return text.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
var STYLE = {
	text: 0,
	number: 0,
	date: 1,
	datetime: 2,
	percent: 4
};
var HEADER_STYLE = 3;
var WRAPPED_STYLE = 5;
var MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
var REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
var PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships";
var CT = "application/vnd.openxmlformats-officedocument.spreadsheetml.";
/** Text cells point into one shared list, as Excel itself writes them. */
var SharedStrings = class {
	index = Object.create(null);
	list = [];
	uses = 0;
	add(text) {
		this.uses++;
		const known = this.index[text];
		if (known !== void 0) return known;
		const at = this.list.length;
		this.index[text] = at;
		this.list.push(text);
		return at;
	}
	xml() {
		return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="${MAIN}" count="${this.uses}" uniqueCount="${this.list.length}">` + this.list.map((text) => `<si><t xml:space="preserve">${escapeXml(text)}</t></si>`).join("") + "</sst>";
	}
};
function cellXml(ref, value, style, strings) {
	if (value === null || value === "") return "";
	const s = style === 0 ? "" : ` s="${style}"`;
	if (typeof value === "number") return Number.isFinite(value) ? `<c r="${ref}"${s}><v>${value}</v></c>` : "";
	return `<c r="${ref}"${s} t="s"><v>${strings.add(value)}</v></c>`;
}
function isCell(value) {
	return typeof value === "object" && value !== null;
}
function sheetXml(sheet, strings, hasTable) {
	const columns = sheet.columns;
	const lastColumn = indexToColumn(columns.length - 1);
	const lastRow = (hasTable ? Math.max(sheet.rows.length, 1) : sheet.rows.length) + 1;
	const parts = [];
	parts.push("<row r=\"1\">" + columns.map((column, c) => cellXml(indexToColumn(c) + "1", column.name, HEADER_STYLE, strings)).join("") + "</row>");
	sheet.rows.forEach((row, r) => {
		const n = r + 2;
		const cells = columns.map((column, c) => {
			const entry = row[c];
			const value = isCell(entry) ? entry.value : entry ?? null;
			const kind = isCell(entry) ? entry.kind : column.kind;
			return cellXml(indexToColumn(c) + n, value, sheet.plain && kind === "text" ? WRAPPED_STYLE : STYLE[kind], strings);
		});
		parts.push(`<row r="${n}">` + cells.join("") + "</row>");
	});
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="${MAIN}" xmlns:r="${REL}"><dimension ref="A1:${lastColumn}${lastRow}"/><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>` + columns.map((column, c) => `<col min="${c + 1}" max="${c + 1}" width="${column.width ?? 16}" customWidth="1"/>`).join("") + "</cols><sheetData>" + parts.join("") + "</sheetData>" + (hasTable || sheet.plain ? "" : `<autoFilter ref="A1:${lastColumn}${lastRow}"/>`) + validationsXml(sheet.validations ?? []) + (hasTable ? "<tableParts count=\"1\"><tablePart r:id=\"rId1\"/></tableParts>" : "") + "</worksheet>";
}
function tableXml(sheet, id) {
	const ref = `A1:${indexToColumn(sheet.columns.length - 1)}${Math.max(sheet.rows.length, 1) + 1}`;
	const name = escapeXml(sheet.table ?? "");
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><table xmlns="${MAIN}" id="${id}" name="${name}" displayName="${name}" ref="${ref}" totalsRowShown="0"><autoFilter ref="${ref}"/><tableColumns count="${sheet.columns.length}">` + sheet.columns.map((column, c) => `<tableColumn id="${c + 1}" name="${escapeXml(column.name)}"/>`).join("") + "</tableColumns><tableStyleInfo name=\"TableStyleMedium2\" showFirstColumn=\"0\" showLastColumn=\"0\" showRowStripes=\"1\" showColumnStripes=\"0\"/></table>";
}
var STYLES$1 = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="${MAIN}"><numFmts count="2"><numFmt numFmtId="164" formatCode="dd/mm/yyyy"/><numFmt numFmtId="165" formatCode="dd/mm/yyyy hh:mm"/></numFmts><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="6"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="164" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/><xf numFmtId="165" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/><xf numFmtId="9" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>`;
/** Builds a workbook: each sheet is a bold, frozen header row and its rows, optionally as a named table. */
function writeWorkbookSheets(sheets) {
	const strings = new SharedStrings();
	const files = {};
	let types = "";
	let sheetList = "";
	let workbookRels = "";
	let tableCount = 0;
	sheets.forEach((sheet, i) => {
		const n = i + 1;
		const hasTable = sheet.table !== void 0 && sheet.table !== "";
		files[`xl/worksheets/sheet${n}.xml`] = strToU8(sheetXml(sheet, strings, hasTable));
		types += `<Override PartName="/xl/worksheets/sheet${n}.xml" ContentType="${CT}worksheet+xml"/>`;
		sheetList += `<sheet name="${escapeXml(sheet.name.slice(0, 31))}" sheetId="${n}" r:id="rId${n}"/>`;
		workbookRels += `<Relationship Id="rId${n}" Type="${REL}/worksheet" Target="worksheets/sheet${n}.xml"/>`;
		if (hasTable) {
			tableCount++;
			files[`xl/tables/table${tableCount}.xml`] = strToU8(tableXml(sheet, tableCount));
			files[`xl/worksheets/_rels/sheet${n}.xml.rels`] = strToU8(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="${PKG_REL}"><Relationship Id="rId1" Type="${REL}/table" Target="../tables/table${tableCount}.xml"/></Relationships>`);
			types += `<Override PartName="/xl/tables/table${tableCount}.xml" ContentType="${CT}table+xml"/>`;
		}
	});
	const stylesId = sheets.length + 1;
	const stringsId = sheets.length + 2;
	files["[Content_Types].xml"] = strToU8(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="${CT}sheet.main+xml"/>` + types + `<Override PartName="/xl/styles.xml" ContentType="${CT}styles+xml"/><Override PartName="/xl/sharedStrings.xml" ContentType="${CT}sharedStrings+xml"/></Types>`);
	files["_rels/.rels"] = strToU8(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="${PKG_REL}"><Relationship Id="rId1" Type="${REL}/officeDocument" Target="xl/workbook.xml"/></Relationships>`);
	files["xl/workbook.xml"] = strToU8(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="${MAIN}" xmlns:r="${REL}"><bookViews><workbookView/></bookViews><sheets>${sheetList}</sheets></workbook>`);
	files["xl/_rels/workbook.xml.rels"] = strToU8(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="${PKG_REL}">` + workbookRels + `<Relationship Id="rId${stylesId}" Type="${REL}/styles" Target="styles.xml"/><Relationship Id="rId${stringsId}" Type="${REL}/sharedStrings" Target="sharedStrings.xml"/></Relationships>`);
	files["xl/styles.xml"] = strToU8(STYLES$1);
	files["xl/sharedStrings.xml"] = strToU8(strings.xml());
	return zipSync(files);
}
// src/core/inputs/inputsFile.ts
var INPUT_TABLES = {
	settings: "InSettings",
	engineers: "InEngineers",
	ratings: "InRatings",
	actions: "InActions"
};
/**
* The Contacts sheet (Sent to): one row per project with the address of the office and of the
* client, for the Remind message of an item they hold. Its Project column is also the list the
* Actions sheet offers. An inputs file made before the rule has no such table: that is not a
* mistake, the addresses are simply unknown.
*/
var CONTACTS_TABLE = "InContacts";
/**
* Handovers (redesign of 3/12/2026): who was responsible for a project between two days. Locked: the
* approved evaluation of a month, kept as it was approved. Both are optional tables: a workbook made
* before them reads with no note.
*/
var HANDOVERS_TABLE = "InHandovers";
var HANDOVERS_COLUMNS = [
	"Project",
	"Engineer",
	"From",
	"To"
];
/**
* Completed (Tareq, 1/1/2027): the projects that were finished and handed over, each with the day.
* An optional table too. It is not the Handovers table, which is for a project passing from one
* engineer to another.
*/
var COMPLETED_TABLE = "InCompleted";
var COMPLETED_COLUMNS = [
	"Project",
	"Handed over on",
	"Note"
];
var LOCKED_TABLE = "InLocked";
var LOCKED_COLUMNS = [
	"Month",
	"Engineer",
	"Evaluation",
	"Grade",
	"Bonus share",
	"Month score",
	"On time",
	"Field",
	"Record",
	"Your rating",
	"Replies",
	"On-time share",
	"Late at month end",
	"Projects",
	"Best performer",
	"Locked on"
];
/** The row of InSettings that holds the address of the engineers' logs folder. */
var LOGS_FOLDER_KEY = "LogsFolder";
var ENGINEERS_COLUMNS = [
	"Engineer",
	"Email",
	"Email 2"
];
var RATINGS_COLUMNS = [
	"Month",
	"Engineer",
	"Review quality",
	"Site inspection",
	"Contractor",
	"Quality & safety",
	"Discipline",
	"Comment"
];
var ACTIONS_COLUMNS = [
	"Raised",
	"Issue",
	"Project",
	"Owner",
	"Due",
	"Status",
	"For report",
	"Notes"
];
/** How each setting is written, and what it means, in the words of the Settings page. */
var SETTING_INFO = {
	sTarget: ["percent", "On-time target: share of replies issued by the due date"],
	sDueSoon: ["number", "Due-soon window (days): open items due within this many days are listed as due soon"],
	sWatchOver: ["number", "Follow up when overdue items reach this number"],
	sActOver: ["number", "Intervene when overdue items reach this number"],
	sActAge: ["number", "Intervene when one item is overdue by more than this many days"],
	sActRate: ["percent", "Intervene when the on-time rate is below this"],
	sContrAlert: ["number", "Follow up when the contractor holds an item for more than this many days"],
	sWatchIdle: ["number", "Follow up when a log is not saved for this many days"],
	sActIdle: ["number", "Intervene when a log is not saved for this many days"],
	sMinRep: ["number", "Minimum replies before a rate is judged"],
	sPgRed: ["number", "Progress: behind plan from this many points"],
	sPgAmber: ["number", "Progress: slightly behind from this many points"],
	sPgStale: ["number", "Progress: not updated after this many days"],
	wResp: ["percent", "Score weight: response"],
	wIR: ["percent", "Score weight: IR first-time pass"],
	wDisc: ["percent", "Score weight: weekly reports"],
	wRate: ["percent", "Score weight: monthly rating (Excel dashboard; the web evaluation uses wManager)"],
	kOnFull: ["percent", "On-time score: full points at this rate"],
	kOnZero: ["percent", "On-time score: zero points at this rate"],
	kOnShare: ["percent", "On-time share of the response score (the rest is the backlog)"],
	kPenOne: ["number", "Backlog: points lost per overdue item"],
	kPenOld: ["number", "Backlog: more points lost when an item is over 7 days late"],
	kIrFull: ["percent", "IR first pass: full points at this rate"],
	kIrZero: ["percent", "IR first pass: zero points at this rate"],
	sWeeklyStart: ["date", "Weekly reports are due from this Thursday"],
	sWkGrace: ["number", "Weekly report: days of grace after Thursday"],
	gradeA: ["number", "Grade A from this score"],
	gradeB: ["number", "Grade B from this score"],
	gradeC: ["number", "Grade C from this score"],
	bonusA: ["percent", "Bonus share for grade A"],
	bonusB: ["percent", "Bonus share for grade B"],
	bonusC: ["percent", "Bonus share for grade C"],
	bonusD: ["percent", "Bonus share for grade D"]
};
var SETTING_KEYS = Object.keys(DEFAULT_SETTINGS);
/** The seven settings only the web has: weights are shares, the two limits whole days, the start a date. */
var WEB_SETTING_INFO = {
	wTime: ["percent", "Evaluation weight: replies on time"],
	wField: ["percent", "Evaluation weight: inspection requests answered on time (weekly reports are in Record)"],
	wRecord: ["percent", "Evaluation weight: the log kept in order"],
	wManager: ["percent", "Evaluation weight: your rating (the four evaluation weights add up to 100%)"],
	sLateSoft: ["number", "A reply late by up to this many days keeps half its credit"],
	sLateHard: ["number", "A reply late by up to this many days keeps a quarter of its credit; later keeps none"],
	sEvalStart: ["date", "The first month the evaluation average takes (any day of that month)"]
};
var WEB_KEYS = Object.keys(DEFAULT_WEB_SETTINGS);
/** The choices of the Management actions sheet of the Excel dashboard. */
var ACTION_STATUSES = [
	"Open",
	"Planned",
	"In progress",
	"Done"
];
var YES_NO = ["Yes", "No"];
var oneOf = (text, choices) => choices.some((choice) => choice.toLowerCase() === text.trim().toLowerCase());
var MONTH_NAMES = [
	"Jan",
	"Feb",
	"Mar",
	"Apr",
	"May",
	"Jun",
	"Jul",
	"Aug",
	"Sep",
	"Oct",
	"Nov",
	"Dec"
];
/** The first day of the month of a date, as a serial: how the engine names a month. */
function firstOfMonth(serial) {
	if (serial === null) return null;
	const iso = serialToIsoDate(Math.floor(serial));
	return dateToSerial(Number(iso.slice(0, 4)), Number(iso.slice(5, 7)), 1);
}
function monthLabel(serial) {
	const iso = serialToIsoDate(serial);
	return MONTH_NAMES[Number(iso.slice(5, 7)) - 1] + " " + iso.slice(0, 4);
}
/** Access to the cells of a table row by column name; a missing column reads as an empty cell. */
function reader(table) {
	const at = Object.create(null);
	table.columns.forEach((name, i) => {
		at[name.trim().toLowerCase()] = i;
	});
	return (row, column) => {
		const i = at[column.toLowerCase()];
		return i === void 0 ? void 0 : row[i];
	};
}
function missingColumns(table, wanted) {
	const have = table.columns.map((name) => name.trim().toLowerCase());
	return wanted.filter((name) => have.indexOf(name.toLowerCase()) === -1);
}
/**
* Reads the four tables. Only a missing InSettings table stops the reading; anything else that is
* wrong is listed in `problems` and the rest is still read. A setting that is missing or not a
* number keeps its default value.
*/
function readInputs(book) {
	const problems = [];
	const open = (name, columns) => {
		const table = book.readTable(name);
		if (!table) {
			problems.push("Table " + name + " was not found");
			return null;
		}
		const missing = missingColumns(table, columns);
		if (missing.length > 0) problems.push("Table " + name + " has no column " + missing.join(", "));
		return table;
	};
	const settingsTable = book.readTable(INPUT_TABLES.settings);
	if (!settingsTable) throw new Error("This workbook has no " + INPUT_TABLES.settings + " table, so it is not the dashboard inputs file");
	const missing = missingColumns(settingsTable, ["Setting", "Value"]);
	if (missing.length > 0) throw new Error("Table " + INPUT_TABLES.settings + " has no column " + missing.join(", "));
	const values = {};
	for (const key of SETTING_KEYS) values[key] = DEFAULT_SETTINGS[key];
	const known = Object.create(null);
	for (const key of SETTING_KEYS) known[key.toLowerCase()] = key;
	const seen = Object.create(null);
	const web = {};
	for (const key of WEB_KEYS) web[key] = DEFAULT_WEB_SETTINGS[key];
	const webKnown = Object.create(null);
	for (const key of WEB_KEYS) webKnown[key.toLowerCase()] = key;
	let logsFolder = "";
	const cellOf = reader(settingsTable);
	for (const row of settingsTable.rows) {
		const name = toText(cellOf(row, "Setting"));
		if (name === "") continue;
		const value = cellOf(row, "Value");
		if (name.toLowerCase() === "LogsFolder".toLowerCase()) {
			logsFolder = toText(value);
			continue;
		}
		const webKey = webKnown[name.toLowerCase()];
		if (webKey !== void 0) {
			readWebSetting(webKey, value, web, problems);
			continue;
		}
		const key = known[name.toLowerCase()];
		if (key === void 0) {
			problems.push("Setting " + name + " is not known and was ignored");
			continue;
		}
		const kind = SETTING_INFO[key][0];
		const number = kind === "date" ? toDate(value) : toNum(value);
		seen[key] = true;
		if (number === null) problems.push("Setting " + key + " has no number; its default " + DEFAULT_SETTINGS[key] + " is used");
		else if (kind === "percent" && number > 1 && number <= 100) {
			values[key] = number / 100;
			problems.push("Setting " + key + " is written as " + number + "; it is read as " + number + "%");
		} else if (number < 0 || kind === "percent" && number > 100) problems.push("Setting " + key + " cannot be " + number + "; its default " + DEFAULT_SETTINGS[key] + " is used");
		else values[key] = number;
	}
	const evalWeights = web.wTime + web.wField + web.wRecord + web.wManager;
	if (Math.abs(evalWeights - 1) > 5e-4) problems.push("The four evaluation weights add up to " + Math.round(evalWeights * 1e3) / 10 + "%, not 100%");
	for (const key of SETTING_KEYS) if (!seen[key]) problems.push("Setting " + key + " is missing; its default " + DEFAULT_SETTINGS[key] + " is used");
	if (logsFolder === "") problems.push("Setting LogsFolder (the address of the logs folder) is empty");
	const directory = [];
	const engineers = open(INPUT_TABLES.engineers, ENGINEERS_COLUMNS);
	if (engineers) {
		const cell = reader(engineers);
		for (const row of engineers.rows) {
			const engineer = toText(cell(row, "Engineer"));
			if (engineer !== "") directory.push({
				engineer,
				mail: toText(cell(row, "Email")),
				mail2: toText(cell(row, "Email 2"))
			});
		}
	}
	const ratings = [];
	const ratingsTable = open(INPUT_TABLES.ratings, RATINGS_COLUMNS);
	if (ratingsTable) {
		const cell = reader(ratingsTable);
		for (const row of ratingsTable.rows) {
			const engineer = toText(cell(row, "Engineer"));
			const month = firstOfMonth(toDate(cell(row, "Month")));
			const who = "Rating of " + (engineer === "" ? "an unnamed engineer" : engineer) + (month === null ? "" : " for " + monthLabel(month));
			const score = (column) => {
				const value = toNum(cell(row, column));
				if (value === null || value >= 1 && value <= 5) return value;
				problems.push(who + ": " + column + " is " + value + "; a score is 1 to 5, so it was left out");
				return null;
			};
			const rating = {
				month,
				engineer,
				reviewQuality: score("Review quality"),
				siteInspection: score("Site inspection"),
				contractor: score("Contractor"),
				qualitySafety: score("Quality & safety"),
				discipline: score("Discipline"),
				comment: toText(cell(row, "Comment"))
			};
			const scored = rating.reviewQuality !== null || rating.siteInspection !== null || rating.contractor !== null || rating.qualitySafety !== null || rating.discipline !== null;
			if (engineer === "" && month === null && !scored) continue;
			if (scored && month === null) problems.push(who + " has no month, so it is not counted");
			if (scored && engineer === "") problems.push(who + " has no engineer, so it is not counted");
			ratings.push(rating);
		}
	}
	const actions = [];
	const actionsTable = open(INPUT_TABLES.actions, ACTIONS_COLUMNS);
	if (actionsTable) {
		const cell = reader(actionsTable);
		for (const row of actionsTable.rows) {
			const action = {
				raised: toDate(cell(row, "Raised")),
				issue: toText(cell(row, "Issue")),
				project: toText(cell(row, "Project")),
				owner: toText(cell(row, "Owner")),
				due: toDate(cell(row, "Due")),
				status: toText(cell(row, "Status")),
				forReport: toText(cell(row, "For report")),
				notes: toText(cell(row, "Notes"))
			};
			if (action.raised === null && action.due === null && action.issue === "" && action.project === "" && action.owner === "" && action.status === "" && action.forReport === "" && action.notes === "") continue;
			const what = "Action \"" + (action.issue.length > 40 ? action.issue.slice(0, 40) + "…" : action.issue) + "\"";
			if (action.status !== "" && !oneOf(action.status, ACTION_STATUSES)) problems.push(what + ": status \"" + action.status + "\" is not one of " + ACTION_STATUSES.join(", "));
			if (action.forReport !== "" && !oneOf(action.forReport, YES_NO)) problems.push(what + ": For report is \"" + action.forReport + "\", not Yes or No");
			actions.push(action);
		}
	}
	const contacts = [];
	const contactsTable = book.readTable(CONTACTS_TABLE);
	if (contactsTable) {
		const cell = reader(contactsTable);
		for (const row of contactsTable.rows) {
			const project = toText(cell(row, "Project"));
			if (project !== "") contacts.push({
				project,
				clientName: toText(cell(row, "Client")),
				office: toText(cell(row, "Office e-mail")),
				client: toText(cell(row, "Client e-mail"))
			});
		}
	}
	const handovers = readHandovers(book, problems);
	const locked = readLocked(book, problems);
	const completed = readCompleted(book, problems);
	return {
		settings: values,
		logsFolder,
		directory,
		ratings,
		actions,
		contacts,
		web,
		handovers,
		locked,
		completed,
		problems
	};
}
/** 1 January 2020: a date setting before it is taken as a slip. */
var EARLIEST_DATE = dateToSerial(2020, 1, 1);
var MONTHS$1 = [
	"January",
	"February",
	"March",
	"April",
	"May",
	"June",
	"July",
	"August",
	"September",
	"October",
	"November",
	"December"
];
var monthYear = (serial) => {
	const iso = serialToIsoDate(Math.floor(serial));
	return MONTHS$1[Number(iso.slice(5, 7)) - 1] + " " + iso.slice(0, 4);
};
/** One of the seven web settings: the rules of the Excel settings apply (a share typed as 40 is 40%). */
function readWebSetting(key, value, web, problems) {
	const kind = WEB_SETTING_INFO[key][0];
	const fallback = DEFAULT_WEB_SETTINGS[key];
	const shown = kind === "date" ? monthYear(fallback) : String(fallback);
	const number = kind === "date" ? toDate(value) : toNum(value);
	if (number === null) problems.push("Setting " + key + " has no " + (kind === "date" ? "date" : "number") + "; its default " + shown + " is used");
	else if (kind === "date" && number < EARLIEST_DATE) problems.push("Setting " + key + " reads as " + monthYear(number) + ", before 2020; its default " + shown + " is used");
	else if (kind === "date") web[key] = firstOfMonth(number);
	else if (kind === "percent" && number > 1 && number <= 100) {
		web[key] = number / 100;
		problems.push("Setting " + key + " is written as " + number + "; it is read as " + number + "%");
	} else if (number < 0 || kind === "percent" && number > 100) problems.push("Setting " + key + " cannot be " + number + "; its default " + fallback + " is used");
	else web[key] = kind === "number" ? Math.round(number) : number;
}
var norm = (text) => text.trim().toLowerCase();
/** Handovers: a row that cannot be applied is noted and left out; rows that overlap are noted and kept. */
function readHandovers(book, problems) {
	const table = book.readTable(HANDOVERS_TABLE);
	if (!table) return [];
	const missing = missingColumns(table, HANDOVERS_COLUMNS);
	if (missing.length > 0) problems.push("Table InHandovers has no column " + missing.join(", "));
	const cell = reader(table);
	const kept = [];
	for (const row of table.rows) {
		const project = toText(cell(row, "Project"));
		const engineer = toText(cell(row, "Engineer"));
		const from = toDate(cell(row, "From"));
		const to = toDate(cell(row, "To"));
		if (project === "" && engineer === "" && from === null && to === null) continue;
		if (project === "" || engineer === "") {
			problems.push("Handovers sheet: a row has no " + (project === "" ? "project" : "engineer") + ", so it is not applied");
			continue;
		}
		if (from !== null && to !== null && to < from) {
			problems.push("Handovers sheet: " + project + " / " + engineer + " ends before it starts, so the row is not applied");
			continue;
		}
		kept.push({
			project,
			engineer,
			from,
			to
		});
	}
	const told = Object.create(null);
	for (let i = 0; i < kept.length; i++) for (let j = i + 1; j < kept.length; j++) {
		const a = kept[i];
		const b = kept[j];
		if (norm(a.project) !== norm(b.project) || told[norm(a.project)]) continue;
		if (a.to !== null && b.from !== null && a.to < b.from || b.to !== null && a.from !== null && b.to < a.from) continue;
		told[norm(a.project)] = true;
		problems.push("Handovers sheet: two rows of " + a.project + " overlap in time; the first one counts for the days they share");
	}
	return kept;
}
/**
* Completed: a row that cannot be applied is noted and left out; of two rows of one project the
* first counts. Whether a log is for the project is looked at against the logs (check.ts).
*/
function readCompleted(book, problems) {
	const table = book.readTable(COMPLETED_TABLE);
	if (!table) return [];
	const missing = missingColumns(table, COMPLETED_COLUMNS);
	if (missing.length > 0) problems.push("Table InCompleted has no column " + missing.join(", "));
	const cell = reader(table);
	const kept = [];
	const told = Object.create(null);
	for (const row of table.rows) {
		const project = toText(cell(row, "Project"));
		const on = toDate(cell(row, "Handed over on"));
		if (project === "" && on === null) continue;
		if (project === "") {
			problems.push("Completed sheet: a row has a day and no project, so it is not applied");
			continue;
		}
		if (on === null) {
			problems.push("Completed sheet: " + project + " has no day it was handed over, so the row is not applied");
			continue;
		}
		const first = kept.find((k) => norm(k.project) === norm(project));
		if (first) {
			if (!told[norm(project)]) problems.push("Completed sheet: " + first.project + " is written twice; the first row counts");
			told[norm(project)] = true;
			continue;
		}
		kept.push({
			project,
			on,
			note: toText(cell(row, "Note"))
		});
	}
	return kept;
}
function readLocked(book, problems) {
	const table = book.readTable(LOCKED_TABLE);
	if (!table) return [];
	const missing = missingColumns(table, LOCKED_COLUMNS);
	if (missing.length > 0) problems.push("Table InLocked has no column " + missing.join(", "));
	const cell = reader(table);
	const rows = [];
	for (const row of table.rows) {
		const engineer = toText(cell(row, "Engineer"));
		const month = firstOfMonth(toDate(cell(row, "Month")));
		if (engineer === "" && month === null) continue;
		if (engineer === "" || month === null) {
			problems.push("Locked sheet: a row has no " + (month === null ? "month" : "engineer") + ", so it is not used");
			continue;
		}
		rows.push({
			month,
			engineer,
			evaluation: toNum(cell(row, "Evaluation")),
			grade: toText(cell(row, "Grade")),
			bonus: toNum(cell(row, "Bonus share")),
			score: toNum(cell(row, "Month score")),
			time: toNum(cell(row, "On time")),
			field: toNum(cell(row, "Field")),
			record: toNum(cell(row, "Record")),
			manager: toNum(cell(row, "Your rating")),
			replies: toNum(cell(row, "Replies")) ?? 0,
			onTime: toNum(cell(row, "On-time share")),
			late: toNum(cell(row, "Late at month end")) ?? 0,
			projects: toText(cell(row, "Projects")),
			best: norm(toText(cell(row, "Best performer"))) === "yes",
			lockedOn: toDate(cell(row, "Locked on"))
		});
	}
	return rows;
}
var cell = (value, kind) => ({
	value,
	kind
});
/** The first sheet: what each sheet is for and how a row is added, in English and in Arabic. */
var GUIDE = [
	["The dashboard reads this file every minute. Save the file and the dashboard follows.", "الداش بورد يقرأ هذا الملف كل دقيقة. احفظ الملف فيتبعه الداش بورد."],
	["New projects and new engineers appear in the dashboard by themselves, from the log files in the logs folder. Nothing is typed here for that.", "المشاريع الجديدة والمهندسون الجدد يظهرون في الداش بورد تلقائياً من ملفات السجلات في مجلد السجلات. لا يُكتب هنا شيء لذلك."],
	["To have the new names ready in this file: in the dashboard open Monthly ratings and press \"Prepare inputs file\". It saves a copy of this file with every engineer and project of the logs and a row per engineer for the month. Put that copy in place of this file.", "لتكون الأسماء الجديدة جاهزة في هذا الملف: في الداش بورد افتح Monthly ratings واضغط «Prepare inputs file». يحفظ نسخة من هذا الملف فيها كل مهندسي ومشاريع السجلات وصف لكل مهندس للشهر. ضع تلك النسخة مكان هذا الملف."],
	["To add a row to any sheet: type in the first empty row under the table. The table grows by itself. There is no limit on the number of rows.", "لإضافة صف في أي ورقة: اكتب في أول صف فارغ تحت الجدول، والجدول يكبر وحده. لا حد لعدد الصفوف."],
	["", ""],
	["ENGINEERS: one row per engineer, with the e-mail address the Remind message goes to. Write the name exactly as it is written in the engineer’s log.", "ورقة Engineers: صف لكل مهندس مع البريد الذي تُرسل إليه رسالة Remind. اكتب الاسم تماماً كما هو في سجل المهندس."],
	["If an engineer of the logs has no address here, the dashboard says so at the top of the page.", "إذا كان مهندس في السجلات بلا بريد هنا، يذكر الداش بورد ذلك أعلى الصفحة."],
	["", ""],
	["RATINGS: one row per engineer per month. Month = any day of that month. Engineer = pick from the list. Five scores, each from 1 (weak) to 5 (excellent).", "ورقة Ratings: صف لكل مهندس في كل شهر. Month = أي يوم من ذلك الشهر. Engineer = اختر من القائمة. خمس درجات، كل واحدة من 1 (ضعيف) إلى 5 (ممتاز)."],
	["A new month: copy the names from the Engineers sheet into the Engineer column, type the month beside the first name and drag it down, then score.", "شهر جديد: انسخ الأسماء من ورقة Engineers إلى عمود Engineer، اكتب الشهر بجانب أول اسم واسحبه للأسفل، ثم ضع الدرجات."],
	["A row with no scores is not counted, so rows can be prepared ahead. An empty score is simply left out of the average.", "الصف الذي بلا درجات لا يُحسب، فيمكن تجهيز الصفوف مسبقاً. الدرجة الفارغة لا تدخل في المتوسط."],
	["", ""],
	["CONTACTS: one row per project, with the e-mail address of the office and of the client. Remind writes to them about a submittal the engineer marked as sent to the office or the client. An empty address opens the message with no recipient.", "ورقة Contacts: صف لكل مشروع فيه بريد المكتب وبريد العميل. زر Remind يكتب لهما عن المعاملة التي وسمها المهندس «أُرسلت للمكتب أو العميل». الخانة الفارغة تفتح الرسالة بلا عنوان."],
	["", ""],
	["HANDOVERS: when a project passes from one engineer to another, one row per engineer: Project, Engineer, From, To. Every day counts for the engineer who was responsible that day. Leave From empty for “from the start”, To empty for “until today”. The project and the engineer are picked from lists.", "ورقة Handovers: عند انتقال مشروع من مهندس إلى آخر، صف لكل مهندس: Project و Engineer و From و To. كل يوم يُحسب للمهندس الذي كان مسؤولاً فيه. اترك From فارغة لـ «منذ البداية» و To فارغة لـ «حتى اليوم». المشروع والمهندس يُختاران من قائمة."],
	["", ""],
	["COMPLETED: when a project is finished and handed over, one row: Project and the day it was handed over (a note is optional). From that day the dashboard lists it under \"Completed and handed over\" on the Projects page and no longer counts it among the current projects. Nothing more is asked of its engineer, and what he did before that day stays in his evaluation. This is not the Handovers sheet, which is for a project passing from one engineer to another.", "ورقة Completed: عند انتهاء مشروع وتسليمه، صف واحد: المشروع وتاريخ التسليم (والملاحظة اختيارية). من ذلك التاريخ يعرضه الداش بورد في قسم «Completed and handed over» في صفحة Projects ولا يحسبه مع المشاريع الجارية. لا يُطلب من مهندسه شيء بعده، وما فعله قبله يبقى في تقييمه. هذه ليست ورقة Handovers، فتلك لانتقال مشروع من مهندس لآخر."],
	["", ""],
	["LOCKED: the approved figures of a month. They are written by \"Lock month\" on the Engineers page of the dashboard, into a copy of this file that you put in place of it. Once a month is locked the dashboard shows these figures for it, whatever the logs say later. The rows are not edited by hand.", "ورقة Locked: الأرقام المعتمدة لشهر. يكتبها زر «Lock month» في صفحة Engineers في الداش بورد، في نسخة من هذا الملف تضعها مكانه. بعد إقفال الشهر يعرض الداش بورد هذه الأرقام له مهما تغيّرت السجلات بعدها. لا تُعدَّل صفوفها باليد."],
	["", ""],
	["The Client column of Contacts is the client the project belongs to. The dashboard groups the projects by it.", "عمود Client في ورقة Contacts هو العميل الذي يتبعه المشروع. الداش بورد يجمع المشاريع به."],
	["", ""],
	["ACTIONS: one row per issue raised to management. Status and For report are picked from their lists. For report = Yes shows the issue in the printed report.", "ورقة Actions: صف لكل موضوع مرفوع للإدارة. Status و For report يُختاران من القائمة. For report = Yes يُظهر الموضوع في التقرير المطبوع."],
	["", ""],
	["SETTINGS: the rules of the dashboard (targets, limits, score weights). Change the Value column only. Percentages are typed as 90%.", "ورقة Settings: قواعد الداش بورد (الأهداف، الحدود، أوزان التقييم). غيّر عمود Value فقط. النسب تُكتب هكذا: 90%."],
	["", ""],
	["Do not rename the sheets’ tables or the column headers: the dashboard finds them by name. If something is typed wrongly, the dashboard shows a note at the top of the page.", "لا تغيّر أسماء الجداول ولا عناوين الأعمدة: الداش بورد يجدها بأسمائها. إذا كُتب شيء خطأ يُظهر الداش بورد ملاحظة أعلى الصفحة."]
];
/** The inputs workbook for these values: four sheets, each one a named table. */
function writeInputs(data) {
	const web = data.web ?? DEFAULT_WEB_SETTINGS;
	const settingsRows = SETTING_KEYS.map((key) => [
		key,
		cell(data.settings[key], SETTING_INFO[key][0]),
		SETTING_INFO[key][1]
	]);
	for (const key of WEB_KEYS) settingsRows.push([
		key,
		cell(web[key], WEB_SETTING_INFO[key][0]),
		WEB_SETTING_INFO[key][1]
	]);
	settingsRows.push([
		LOGS_FOLDER_KEY,
		cell(data.logsFolder, "text"),
		"Address of the engineers’ logs folder on OneDrive or SharePoint"
	]);
	const score = (column) => ({
		column,
		rule: { list: [
			"1",
			"2",
			"3",
			"4",
			"5"
		] },
		prompt: "1 = weak, 5 = excellent. Leave empty if not rated.",
		error: "A score is a whole number from 1 to 5."
	});
	const date = (column, prompt) => ({
		column,
		rule: { date: true },
		prompt,
		error: "Type a date, for example 01/12/2026."
	});
	const sheets = [
		{
			name: "How to fill",
			plain: true,
			columns: [{
				name: "How to fill this file",
				kind: "text",
				width: 95
			}, {
				name: "طريقة التعبئة",
				kind: "text",
				width: 80
			}],
			rows: GUIDE.map((line) => [line[0], line[1]])
		},
		{
			name: "Settings",
			table: INPUT_TABLES.settings,
			columns: [
				{
					name: "Setting",
					kind: "text",
					width: 18
				},
				{
					name: "Value",
					kind: "number",
					width: 22
				},
				{
					name: "Meaning",
					kind: "text",
					width: 80
				}
			],
			rows: settingsRows,
			validations: [{
				column: 1,
				rule: { any: true },
				prompt: "Change the value only. Do not rename, add or delete a setting."
			}]
		},
		{
			name: "Engineers",
			table: INPUT_TABLES.engineers,
			columns: [
				{
					name: "Engineer",
					kind: "text",
					width: 30
				},
				{
					name: "Email",
					kind: "text",
					width: 40
				},
				{
					name: "Email 2",
					kind: "text",
					width: 40
				}
			],
			rows: data.directory.map((d) => [
				d.engineer,
				d.mail,
				d.mail2
			]),
			validations: [
				{
					column: 0,
					rule: { any: true },
					prompt: "The name exactly as written in the engineer’s log. New engineer: type in the first empty row."
				},
				{
					column: 1,
					rule: { any: true },
					prompt: "The address the Remind message goes to."
				},
				{
					column: 2,
					rule: { any: true },
					prompt: "Optional: a second address."
				}
			]
		},
		{
			name: "Ratings",
			table: INPUT_TABLES.ratings,
			columns: [
				{
					name: "Month",
					kind: "date",
					width: 14
				},
				{
					name: "Engineer",
					kind: "text",
					width: 30
				},
				{
					name: "Review quality",
					kind: "number",
					width: 16
				},
				{
					name: "Site inspection",
					kind: "number",
					width: 16
				},
				{
					name: "Contractor",
					kind: "number",
					width: 16
				},
				{
					name: "Quality & safety",
					kind: "number",
					width: 16
				},
				{
					name: "Discipline",
					kind: "number",
					width: 16
				},
				{
					name: "Comment",
					kind: "text",
					width: 50
				}
			],
			rows: data.ratings.map((r) => [
				r.month,
				r.engineer,
				r.reviewQuality,
				r.siteInspection,
				r.contractor,
				r.qualitySafety,
				r.discipline,
				r.comment
			]),
			validations: [
				date(0, "Any day of the month being rated, for example 01/12/2026 for December."),
				{
					column: 1,
					rule: { listFormula: "INDIRECT(\"" + INPUT_TABLES.engineers + "[Engineer]\")" },
					prompt: "Pick the engineer from the list (the names of the Engineers sheet).",
					error: "This name is not in the Engineers sheet. Add the engineer there first."
				},
				score(2),
				score(3),
				score(4),
				score(5),
				score(6)
			]
		},
		{
			name: "Actions",
			table: INPUT_TABLES.actions,
			columns: [
				{
					name: "Raised",
					kind: "date",
					width: 14
				},
				{
					name: "Issue",
					kind: "text",
					width: 50
				},
				{
					name: "Project",
					kind: "text",
					width: 30
				},
				{
					name: "Owner",
					kind: "text",
					width: 24
				},
				{
					name: "Due",
					kind: "date",
					width: 14
				},
				{
					name: "Status",
					kind: "text",
					width: 14
				},
				{
					name: "For report",
					kind: "text",
					width: 12
				},
				{
					name: "Notes",
					kind: "text",
					width: 50
				}
			],
			rows: data.actions.map((a) => [
				a.raised,
				a.issue,
				a.project,
				a.owner,
				a.due,
				a.status,
				a.forReport,
				a.notes
			]),
			validations: [
				date(0, "The day the issue was raised."),
				{
					column: 2,
					rule: { listFormula: "INDIRECT(\"InContacts[Project]\")" },
					prompt: "Pick the project, or leave empty for a general issue.",
					error: "This name is not in the Contacts sheet. Keep it only if it is written exactly as in the dashboard.",
					soft: true
				},
				date(4, "The day it is due."),
				{
					column: 5,
					rule: { list: ACTION_STATUSES },
					prompt: "Pick from the list.",
					error: "Pick one of: " + ACTION_STATUSES.join(", ") + "."
				},
				{
					column: 6,
					rule: { list: YES_NO },
					prompt: "Yes = shown in the report under \"Support needed from management\".",
					error: "Pick Yes or No."
				}
			]
		},
		{
			name: "Contacts",
			table: CONTACTS_TABLE,
			columns: [
				{
					name: "Project",
					kind: "text",
					width: 40
				},
				{
					name: "Client",
					kind: "text",
					width: 30
				},
				{
					name: "Office e-mail",
					kind: "text",
					width: 40
				},
				{
					name: "Client e-mail",
					kind: "text",
					width: 40
				}
			],
			rows: (data.contacts ?? []).map((contact) => [
				contact.project,
				contact.clientName ?? "",
				contact.office,
				contact.client
			]),
			validations: [
				{
					column: 0,
					rule: { any: true },
					prompt: "The project name as shown in the dashboard. The dashboard lists the projects when it prepares a copy of this file."
				},
				{
					column: 1,
					rule: { any: true },
					prompt: "The client the project belongs to, written the same for every project of that client. The dashboard groups the projects by it."
				},
				{
					column: 2,
					rule: { any: true },
					prompt: "Who Remind writes to for an item sent to the office. Leave empty if there is none."
				},
				{
					column: 3,
					rule: { any: true },
					prompt: "Who Remind writes to for an item sent to the client. Leave empty if there is none."
				}
			]
		},
		{
			name: "Handovers",
			table: HANDOVERS_TABLE,
			columns: [
				{
					name: "Project",
					kind: "text",
					width: 40
				},
				{
					name: "Engineer",
					kind: "text",
					width: 30
				},
				{
					name: "From",
					kind: "date",
					width: 14
				},
				{
					name: "To",
					kind: "date",
					width: 14
				}
			],
			rows: (data.handovers ?? []).map((h) => [
				h.project,
				h.engineer,
				h.from,
				h.to
			]),
			validations: [
				{
					column: 0,
					rule: { listFormula: "INDIRECT(\"InContacts[Project]\")" },
					prompt: "Pick the project (the names of the Contacts sheet).",
					error: "This name is not in the Contacts sheet. Keep it only if it is written exactly as in the dashboard.",
					soft: true
				},
				{
					column: 1,
					rule: { listFormula: "INDIRECT(\"" + INPUT_TABLES.engineers + "[Engineer]\")" },
					prompt: "Pick the engineer who was responsible (the names of the Engineers sheet).",
					error: "This name is not in the Engineers sheet. Add the engineer there first.",
					soft: true
				},
				date(2, "The first day he was responsible. Leave empty for from the start of the project."),
				date(3, "The last day he was responsible. Leave empty for until today.")
			]
		},
		{
			name: "Completed",
			table: COMPLETED_TABLE,
			columns: [
				{
					name: "Project",
					kind: "text",
					width: 40
				},
				{
					name: "Handed over on",
					kind: "date",
					width: 18
				},
				{
					name: "Note",
					kind: "text",
					width: 50
				}
			],
			rows: (data.completed ?? []).map((c) => [
				c.project,
				c.on,
				c.note
			]),
			validations: [
				{
					column: 0,
					rule: { listFormula: "INDIRECT(\"InContacts[Project]\")" },
					prompt: "Pick the project that was completed and handed over (the names of the Contacts sheet).",
					error: "This name is not in the Contacts sheet. Keep it only if it is written exactly as in the dashboard.",
					soft: true
				},
				date(1, "The day the project was handed over: the last day its engineer answers for it."),
				{
					column: 2,
					rule: { any: true },
					prompt: "Optional: a few words shown beside the project, such as who it was handed over to."
				}
			]
		}
	];
	const locked = data.locked ?? [];
	if (locked.length > 0) sheets.push({
		name: "Locked",
		table: LOCKED_TABLE,
		columns: [
			{
				name: "Month",
				kind: "date",
				width: 14
			},
			{
				name: "Engineer",
				kind: "text",
				width: 30
			},
			{
				name: "Evaluation",
				kind: "number",
				width: 12
			},
			{
				name: "Grade",
				kind: "text",
				width: 8
			},
			{
				name: "Bonus share",
				kind: "percent",
				width: 12
			},
			{
				name: "Month score",
				kind: "number",
				width: 12
			},
			{
				name: "On time",
				kind: "number",
				width: 10
			},
			{
				name: "Field",
				kind: "number",
				width: 10
			},
			{
				name: "Record",
				kind: "number",
				width: 10
			},
			{
				name: "Your rating",
				kind: "number",
				width: 12
			},
			{
				name: "Replies",
				kind: "number",
				width: 10
			},
			{
				name: "On-time share",
				kind: "percent",
				width: 14
			},
			{
				name: "Late at month end",
				kind: "number",
				width: 16
			},
			{
				name: "Projects",
				kind: "text",
				width: 50
			},
			{
				name: "Best performer",
				kind: "text",
				width: 14
			},
			{
				name: "Locked on",
				kind: "date",
				width: 14
			}
		],
		rows: locked.map((r) => [
			r.month,
			r.engineer,
			r.evaluation,
			r.grade,
			r.bonus,
			r.score,
			r.time,
			r.field,
			r.record,
			r.manager,
			r.replies,
			r.onTime,
			r.late,
			r.projects,
			r.best ? "Yes" : "No",
			r.lockedOn
		])
	});
	return writeWorkbookSheets(sheets);
}
// src/core/xlsx/types.ts
var EMPTY_CELL = { value: null };
// src/core/xlsx/xml.ts
var NAMED_ENTITIES = {
	amp: "&",
	lt: "<",
	gt: ">",
	quot: "\"",
	apos: "'"
};
/** Decodes XML entities (&amp; &#10; &#x0A; ...). */
function decodeXml(text) {
	if (text.indexOf("&") === -1) return text;
	return text.replace(/&(#[xX][0-9a-fA-F]+|#[0-9]+|[a-zA-Z]+);/g, (whole, body) => {
		if (body.charAt(0) === "#") {
			const code = body.charAt(1) === "x" || body.charAt(1) === "X" ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
			return Number.isFinite(code) ? String.fromCodePoint(code) : whole;
		}
		const known = NAMED_ENTITIES[body];
		return known === void 0 ? whole : known;
	});
}
/** Excel stores control characters in strings as _xHHHH_ (for example _x000A_ for a line feed). */
function decodeExcelEscapes(text) {
	if (text.indexOf("_x") === -1) return text;
	return text.replace(/_x([0-9A-Fa-f]{4})_/g, (_whole, hex) => String.fromCharCode(parseInt(hex, 16)));
}
/** Reads one attribute from a start tag. Returns undefined when the attribute is absent. */
function attr(tag, name) {
	const match = new RegExp("\\s" + name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "=\"([^\"]*)\"").exec(tag);
	return match ? decodeXml(match[1]) : void 0;
}
/** Returns every start tag (or self-closing tag) with the given element name. */
function startTags(xml, element) {
	const pattern = new RegExp("<" + element + "(?=[\\s/>])[^>]*>", "g");
	return xml.match(pattern) ?? [];
}
/** Resolves a relationship target against the folder of the part that owns the relationship. */
function resolvePartPath(baseDir, target) {
	if (target.charAt(0) === "/") return target.slice(1);
	const segments = baseDir.split("/").filter((s) => s !== "");
	for (const piece of target.split("/")) if (piece === "..") segments.pop();
	else if (piece !== "." && piece !== "") segments.push(piece);
	return segments.join("/");
}
function dirOf(partPath) {
	const cut = partPath.lastIndexOf("/");
	return cut === -1 ? "" : partPath.slice(0, cut);
}
function fileOf(partPath) {
	const cut = partPath.lastIndexOf("/");
	return cut === -1 ? partPath : partPath.slice(cut + 1);
}
// src/core/xlsx/sheet.ts
/** Reads xl/sharedStrings.xml into a list indexed by shared-string id. */
function readSharedStrings(xml) {
	if (!xml) return [];
	const out = [];
	const item = /<si\s*\/>|<si>([\s\S]*?)<\/si>/g;
	let match;
	while ((match = item.exec(xml)) !== null) out.push(match[1] === void 0 ? "" : richText(match[1]));
	return out;
}
/** Joins the <t> runs of a string item, ignoring phonetic (furigana) runs. */
function richText(body) {
	const clean = body.indexOf("<rPh") === -1 ? body : body.replace(/<rPh\b[\s\S]*?<\/rPh>/g, "");
	let text = "";
	const run = /<t(?:\s[^>]*)?>([^<]*)<\/t>/g;
	let match;
	while ((match = run.exec(clean)) !== null) text += match[1];
	return decodeExcelEscapes(decodeXml(text));
}
var ROW_NUMBER = /\sr="(\d+)"/;
var CELL = /<c(?=[\s/>])([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g;
var CELL_REF = /\sr="([A-Z]+)\d+"/;
var CELL_TYPE = /\st="([^"]*)"/;
var CELL_STYLE = /\ss="(\d+)"/;
var CELL_VALUE = /<v(?:\s[^>]*)?>([^<]*)<\/v>/;
var INLINE_STRING = /<is>([\s\S]*?)<\/is>/;
/**
* Reads the saved values of a rectangular range from a worksheet part.
* Only <row> elements inside the range are examined; the rest of the sheet is skipped.
*/
function readRange(sheetXml, range, ctx) {
	const rowCount = range.r2 - range.r1 + 1;
	const colCount = range.c2 - range.c1 + 1;
	const rows = [];
	for (let i = 0; i < rowCount; i++) {
		const row = new Array(colCount);
		for (let j = 0; j < colCount; j++) row[j] = EMPTY_CELL;
		rows.push(row);
	}
	const dataStart = sheetXml.indexOf("<sheetData");
	if (dataStart === -1) return rows;
	const dataEndFound = sheetXml.indexOf("</sheetData>", dataStart);
	const dataEnd = dataEndFound === -1 ? sheetXml.length : dataEndFound;
	let pos = dataStart;
	let rowNumber = 0;
	for (;;) {
		const rowStart = sheetXml.indexOf("<row", pos);
		if (rowStart === -1 || rowStart >= dataEnd) break;
		const tagEnd = sheetXml.indexOf(">", rowStart);
		if (tagEnd === -1) break;
		const tag = sheetXml.slice(rowStart, tagEnd + 1);
		const numbered = ROW_NUMBER.exec(tag);
		rowNumber = numbered ? parseInt(numbered[1], 10) : rowNumber + 1;
		if (rowNumber > range.r2) break;
		if (tag.charAt(tag.length - 2) === "/") {
			pos = tagEnd + 1;
			continue;
		}
		const rowEnd = sheetXml.indexOf("</row>", tagEnd);
		if (rowEnd === -1) break;
		if (rowNumber >= range.r1) readRowCells(sheetXml.slice(tagEnd + 1, rowEnd), rows[rowNumber - range.r1], range, ctx);
		pos = rowEnd + 6;
	}
	return rows;
}
function readRowCells(rowXml, target, range, ctx) {
	CELL.lastIndex = 0;
	let match;
	let position = -1;
	while ((match = CELL.exec(rowXml)) !== null) {
		const attrs = match[1];
		const ref = CELL_REF.exec(attrs);
		position = ref ? columnToIndex(ref[1]) : position + 1;
		if (position < range.c1 || position > range.c2) continue;
		const body = match[2];
		if (body === void 0 || body === "") continue;
		const cell = readCell(attrs, body, ctx);
		if (cell !== EMPTY_CELL) target[position - range.c1] = cell;
	}
}
function readCell(attrs, body, ctx) {
	const typeMatch = CELL_TYPE.exec(attrs);
	const type = typeMatch ? typeMatch[1] : "n";
	if (type === "inlineStr") {
		const inline = INLINE_STRING.exec(body);
		return inline ? { value: richText(inline[1]) } : EMPTY_CELL;
	}
	const valueMatch = CELL_VALUE.exec(body);
	if (!valueMatch) return EMPTY_CELL;
	const raw = valueMatch[1];
	switch (type) {
		case "s": {
			const text = ctx.sharedStrings[parseInt(raw, 10)];
			return { value: text === void 0 ? "" : text };
		}
		case "str": return { value: decodeExcelEscapes(decodeXml(raw)) };
		case "b": return { value: raw === "1" };
		case "e": return {
			value: null,
			error: decodeXml(raw)
		};
		case "d": return {
			value: raw,
			isDate: true
		};
		default: {
			if (raw === "") return EMPTY_CELL;
			const num = Number(raw);
			if (Number.isNaN(num)) return { value: decodeXml(raw) };
			const styleMatch = CELL_STYLE.exec(attrs);
			return (styleMatch ? ctx.dateStyles[parseInt(styleMatch[1], 10)] === true : false) ? {
				value: num,
				isDate: true
			} : { value: num };
		}
	}
}
// src/core/xlsx/styles.ts
function isBuiltInDateFormat(id) {
	return id >= 14 && id <= 22 || id >= 27 && id <= 36 || id >= 45 && id <= 47 || id >= 50 && id <= 58;
}
/** True when a custom format code formats the number as a date or time. */
function isDateFormatCode(code) {
	const bare = code.replace(/"[^"]*"/g, "").replace(/\\./g, "").replace(/\[(?!h+\]|m+\]|s+\])[^\]]*\]/gi, "").replace(/[_*]./g, "");
	if (/general/i.test(bare)) return false;
	return /[dmyhs]/i.test(bare);
}
/**
* Reads xl/styles.xml and returns, for every cell style index (the "s" attribute of a cell),
* whether that style displays the number as a date or time.
*/
function readDateStyles(stylesXml) {
	if (!stylesXml) return [];
	const custom = /* @__PURE__ */ new Map();
	for (const tag of startTags(stylesXml, "numFmt")) {
		const id = attr(tag, "numFmtId");
		const code = attr(tag, "formatCode");
		if (id !== void 0 && code !== void 0) custom.set(parseInt(id, 10), code);
	}
	const start = stylesXml.indexOf("<cellXfs");
	const end = stylesXml.indexOf("</cellXfs>");
	if (start === -1 || end === -1) return [];
	const flags = [];
	for (const tag of startTags(stylesXml.slice(start, end), "xf")) {
		const id = parseInt(attr(tag, "numFmtId") ?? "0", 10);
		const code = custom.get(id);
		flags.push(code !== void 0 ? isDateFormatCode(code) : isBuiltInDateFormat(id));
	}
	return flags;
}
// src/core/xlsx/workbook.ts
var WORKBOOK_PART = "xl/workbook.xml";
var WORKBOOK_RELS = "xl/_rels/workbook.xml.rels";
var CORE_PROPS = "docProps/core.xml";
var SHARED_STRINGS = "xl/sharedStrings.xml";
var STYLES = "xl/styles.xml";
function readRelationships(xml) {
	if (!xml) return [];
	return startTags(xml, "Relationship").map((tag) => ({
		id: attr(tag, "Id") ?? "",
		type: attr(tag, "Type") ?? "",
		target: attr(tag, "Target") ?? "",
		rawTarget: (/\sTarget="([^"]*)"/.exec(tag) ?? ["", ""])[1],
		external: attr(tag, "TargetMode") === "External"
	}));
}
/**
* Read-only view of an .xlsx file held in memory.
*
* It reads what Power Query reads today: tables by their defined names, the values saved in the
* cells (nothing is recalculated), and the hyperlinks behind cells. Parts of the package are
* unzipped only when they are needed, because one hidden sheet of an engineer log is ~11 MB.
* The file bytes are never modified.
*/
var Workbook = class {
	sheets;
	tables;
	/** Last-saved time recorded inside the file (docProps/core.xml), ISO 8601 UTC, if present. */
	modified;
	/** True when the workbook uses the 1904 date system. */
	date1904;
	/** Defined names that point at a cell or a range of one sheet, e.g. kRep -> Lists!B18. */
	definedNames;
	data;
	decoder = new TextDecoder("utf-8");
	relsBySheet = /* @__PURE__ */ new Map();
	sheetXml = /* @__PURE__ */ new Map();
	sharedStrings = null;
	dateStyles = null;
	constructor(data) {
		this.data = data;
		const parts = this.unzip((name) => name === WORKBOOK_PART || name === WORKBOOK_RELS || name === CORE_PROPS || name.startsWith("xl/tables/") && name.endsWith(".xml") || name.startsWith("xl/worksheets/_rels/") && name.endsWith(".rels"));
		const workbookXml = parts[WORKBOOK_PART];
		if (workbookXml === void 0) throw new Error("Not an Excel workbook: xl/workbook.xml is missing");
		const workbookRels = /* @__PURE__ */ new Map();
		for (const rel of readRelationships(parts[WORKBOOK_RELS])) workbookRels.set(rel.id, resolvePartPath("xl", rel.target));
		const sheets = [];
		for (const tag of startTags(workbookXml, "sheet")) {
			const path = workbookRels.get(attr(tag, "r:id") ?? "");
			const name = attr(tag, "name");
			if (path === void 0 || name === void 0) continue;
			const state = attr(tag, "state");
			sheets.push({
				name,
				path,
				hidden: state === "hidden" || state === "veryHidden"
			});
		}
		this.sheets = sheets;
		const tables = [];
		for (const sheet of sheets) {
			const rels = readRelationships(parts[dirOf(sheet.path) + "/_rels/" + fileOf(sheet.path) + ".rels"]);
			this.relsBySheet.set(sheet.path, rels);
			for (const rel of rels) {
				if (!rel.type.endsWith("/table")) continue;
				const tableXml = parts[resolvePartPath(dirOf(sheet.path), rel.target)];
				if (tableXml === void 0) continue;
				const info = readTableInfo(tableXml, sheet.name);
				if (info) tables.push(info);
			}
		}
		this.tables = tables;
		const names = [];
		const namePattern = /<definedName\b([^>]*)>([^<]*)<\/definedName>/g;
		let nameMatch;
		while ((nameMatch = namePattern.exec(workbookXml)) !== null) {
			const name = attr("<x" + nameMatch[1] + ">", "name");
			const target = /^'?([^'!]+)'?!([A-Z]+\d+(?::[A-Z]+\d+)?)$/.exec(decodeXml(nameMatch[2]).replace(/\$/g, ""));
			if (name !== void 0 && target) names.push({
				name,
				sheetName: target[1],
				ref: target[2]
			});
		}
		this.definedNames = names;
		const workbookPr = startTags(workbookXml, "workbookPr")[0];
		const date1904 = workbookPr ? attr(workbookPr, "date1904") : void 0;
		this.date1904 = date1904 === "1" || date1904 === "true";
		const core = parts[CORE_PROPS];
		const modified = core ? /<dcterms:modified[^>]*>([^<]*)<\/dcterms:modified>/.exec(core) : null;
		this.modified = modified ? modified[1].trim() : null;
	}
	/** Finds a table by its exact name, the way Power Query does with [Item = name, Kind = "Table"]. */
	table(name) {
		for (const t of this.tables) if (t.name === name) return t;
		return null;
	}
	/** Reads the body rows of a table (header and totals rows excluded). Null when no such table. */
	readTable(name) {
		const info = this.table(name);
		if (!info) return null;
		const sheet = this.sheetByName(info.sheetName);
		if (!sheet) return null;
		const firstRow = info.range.r1 + info.headerRowCount;
		const lastRow = info.range.r2 - info.totalsRowCount;
		const rows = lastRow < firstRow ? [] : readRange(this.loadSheet(sheet.path), {
			c1: info.range.c1,
			c2: info.range.c2,
			r1: firstRow,
			r2: lastRow
		}, {
			sharedStrings: this.loadSharedStrings(),
			dateStyles: this.loadDateStyles()
		});
		return {
			info,
			columns: info.columns,
			rows,
			firstRow
		};
	}
	/**
	* Reads the saved values of a cell range on a sheet, e.g. readSheetRange('Overview', 'A1:BI60').
	* rows[0] is the first row of the range. Null when the sheet does not exist.
	*/
	readSheetRange(sheetName, ref) {
		const sheet = this.sheetByName(sheetName);
		if (!sheet) return null;
		return readRange(this.loadSheet(sheet.path), parseRange(ref), {
			sharedStrings: this.loadSharedStrings(),
			dateStyles: this.loadDateStyles()
		});
	}
	/** Reads the hyperlinks stored behind the cells of a sheet. Links without a relationship are skipped. */
	readHyperlinks(sheetName) {
		const sheet = this.sheetByName(sheetName);
		if (!sheet) return [];
		const xml = this.loadSheet(sheet.path);
		const start = xml.indexOf("<hyperlinks");
		if (start === -1) return [];
		const end = xml.indexOf("</hyperlinks>", start);
		const targets = /* @__PURE__ */ new Map();
		for (const rel of this.relsBySheet.get(sheet.path) ?? []) targets.set(rel.id, rel);
		const links = [];
		for (const tag of startTags(xml.slice(start, end === -1 ? xml.length : end), "hyperlink")) {
			const ref = attr(tag, "ref");
			const rel = targets.get(attr(tag, "r:id") ?? "");
			if (ref === void 0 || rel === void 0) continue;
			const first = /^([A-Z]+)(\d+)/.exec(ref);
			if (!first) continue;
			links.push({
				ref,
				column: first[1],
				row: parseInt(first[2], 10),
				target: rel.target,
				rawTarget: rel.rawTarget,
				external: rel.external
			});
		}
		return links;
	}
	/** Drops the cached sheet XML and strings so the memory can be reclaimed. */
	release() {
		this.sheetXml.clear();
		this.sharedStrings = null;
		this.dateStyles = null;
	}
	sheetByName(name) {
		for (const s of this.sheets) if (s.name === name) return s;
		return null;
	}
	unzip(want) {
		const files = unzipSync(this.data, { filter: (file) => want(file.name) });
		const out = {};
		for (const name of Object.keys(files)) out[name] = this.decoder.decode(files[name]);
		return out;
	}
	loadSheet(path) {
		let xml = this.sheetXml.get(path);
		if (xml === void 0) {
			xml = this.unzip((name) => name === path)[path];
			if (xml === void 0) throw new Error("Sheet part is missing from the workbook: " + path);
			this.sheetXml.set(path, xml);
		}
		return xml;
	}
	loadSharedStrings() {
		if (this.sharedStrings === null) this.sharedStrings = readSharedStrings(this.unzip((name) => name === SHARED_STRINGS)[SHARED_STRINGS]);
		return this.sharedStrings;
	}
	loadDateStyles() {
		if (this.dateStyles === null) this.dateStyles = readDateStyles(this.unzip((name) => name === STYLES)[STYLES]);
		return this.dateStyles;
	}
};
function readTableInfo(tableXml, sheetName) {
	const head = startTags(tableXml, "table")[0];
	if (!head) return null;
	const name = attr(head, "name");
	const ref = attr(head, "ref");
	if (name === void 0 || ref === void 0) return null;
	const columns = startTags(tableXml, "tableColumn").map((tag) => attr(tag, "name") ?? "");
	return {
		name,
		displayName: attr(head, "displayName") ?? name,
		sheetName,
		ref,
		range: parseRange(ref),
		headerRowCount: parseInt(attr(head, "headerRowCount") ?? "1", 10),
		totalsRowCount: parseInt(attr(head, "totalsRowCount") ?? "0", 10),
		columns
	};
}
function openWorkbook(data) {
	return new Workbook(data);
}
// src/core/transform/links.ts
/**
*   Resolve = (target as text, folder as text) => let
*       t0 = Text.Replace(target, "&amp;", "&"),
*       segs = List.Select(Text.Split(Text.TrimEnd(folder, "/"), "/"), each true),
*       ups = List.Count(List.Select(Text.Split(t0, "/"), each _ = "..")),
*       rest = Text.Combine(List.Select(Text.Split(t0, "/"), each _ <> ".."), "/")
*   in if Text.StartsWith(Text.Lower(t0), "http") then t0
*      else Text.Combine(List.FirstN(segs, List.Count(segs) - ups), "/") & "/" & rest
*
* `target` is the relationship target as written in the XML; `folder` is the folder that holds the log.
*/
function resolveLink(target, folder) {
	const t0 = target.split("&amp;").join("&");
	if (t0.toLowerCase().indexOf("http") === 0) return t0;
	const segs = folder.replace(/\/+$/, "").split("/");
	const parts = t0.split("/");
	const ups = parts.filter((p) => p === "..").length;
	const rest = parts.filter((p) => p !== "..").join("/");
	return segs.slice(0, Math.max(0, segs.length - ups)).join("/") + "/" + rest;
}
/** Header row of the engineer's table on the Register sheet, and the columns it can reach. */
var REGISTER_HEADER = "A10:Z10";
/** The letter of the column headed "Document Link" on the Register sheet, or null when no cell of the header row says so. */
function documentLinkColumn(book) {
	const rows = book.readSheetRange("Register", REGISTER_HEADER);
	if (!rows || rows.length === 0) return null;
	for (let c = 0; c < rows[0].length; c++) {
		const value = rows[0][c] ? rows[0][c].value : null;
		if (typeof value === "string" && value.trim().toLowerCase() === "document link") return String.fromCharCode(65 + c);
	}
	return null;
}
/**
* The (row, url) pairs of the Register sheet, in sheet order. Only single-cell links in column
* I or M count. Any failure gives no links, as in the query (`try ... otherwise` an empty table).
*/
function registerLinks(book, folder) {
	try {
		const headed = documentLinkColumn(book);
		const links = [];
		for (const link of book.readHyperlinks("Register")) {
			const letters = link.ref.replace(/[^A-Z]/g, "");
			if (headed !== null ? letters !== headed : letters !== "I" && letters !== "M") continue;
			const row = Number(link.ref.replace(/[^0-9]/g, ""));
			if (!Number.isFinite(row)) continue;
			links.push({
				row,
				url: resolveLink(link.rawTarget, folder)
			});
		}
		return links;
	} catch {
		return [];
	}
}
// src/core/transform/stateOf.ts
/** The three values of the Sent To cell, as the engineer picks them. */
var SENT_TO = [
	"Office",
	"Client",
	"Office + Client"
];
/** The Sent To value in a text, or '' when the text is not one of the three. */
function sentToOf(text) {
	for (const value of SENT_TO) if (text === value) return value;
	return "";
}
var CONTRACTOR_ACTION = "Contractor Action";
/**
* @param latest  Latest Rev (1 = this is the latest revision)
* @param wf      Workflow
* @param np      Next Party
* @param due     Due Date, day serial
* @param resp    Response Date, day serial
* @param recv    Received Date, day serial
* @param asOf    The dashboard date, day serial
*/
function stateOf(latest, wf, np, due, resp, recv, asOf) {
	if (latest !== 1) return {
		state: "Superseded",
		days: null
	};
	if (wf === "Contractor Action") {
		if (resp === null) {
			if (due !== null && due < asOf) return {
				state: "NCR Overdue",
				days: asOf - due
			};
			return {
				state: "NCR Open",
				days: recv === null ? null : asOf - recv
			};
		}
		return {
			state: "NCR Closed",
			days: null
		};
	}
	if (np === "Engineer") {
		if (due === null) return {
			state: "Under Review",
			days: null
		};
		if (due < asOf) return {
			state: "Overdue",
			days: asOf - due
		};
		return {
			state: "Under Review",
			days: due - asOf
		};
	}
	if (np === "Contractor") return {
		state: "With Contractor",
		days: resp === null ? null : asOf - resp
	};
	if (np === "Closed") return {
		state: "Closed",
		days: null
	};
	if (np === "Record Only") return {
		state: "Record",
		days: null
	};
	const out = sentToOf(np);
	if (out !== "") return {
		state: "With " + out,
		days: due === null ? null : due - asOf
	};
	return {
		state: "Check",
		days: null
	};
}
// src/core/transform/buildFile.ts
/** A table row with access by column name, like a Power Query record. */
var Rec = class {
	columns;
	cells;
	constructor(columns, cells) {
		this.columns = columns;
		this.cells = cells;
	}
	/** Record.Field: undefined when the column does not exist (the query turns that into null). */
	field(name) {
		const i = this.columns.indexOf(name);
		return i === -1 ? void 0 : this.cells[i];
	}
	/** True when any field of the record holds a formula error. */
	hasError() {
		for (const cell of this.cells) if (isErrorCell(cell)) return true;
		return false;
	}
};
function records(table) {
	if (!table) return [];
	return table.rows.map((cells) => new Rec(table.columns, cells));
}
/** Text.BeforeDelimiter(name, ".", {0, RelativePosition.FromEnd}): the name before its last dot. */
function nameWithoutExtension(name) {
	const cut = name.lastIndexOf(".");
	return cut === -1 ? name : name.slice(0, cut);
}
function finish(row) {
	return row;
}
/** The name, in a log, of the cell that holds the day the office / client rule starts. */
var SENT_TO_FROM_NAME = "lgOutFrom";
/** Web only: the day the "Sent to" rule started in this log, or null when the log has no such name. */
function sentToFrom(book) {
	const name = book.definedNames.find((d) => d.name === SENT_TO_FROM_NAME);
	if (!name) return null;
	const cells = book.readSheetRange(name.sheetName, name.ref);
	return cells && cells.length > 0 ? toDate(cells[0][0]) : null;
}
function buildFile(file, ctx) {
	let book;
	try {
		book = openWorkbook(file.data);
	} catch (err) {
		return {
			rows: [],
			warning: "The file could not be opened as an Excel workbook (" + (err instanceof Error ? err.message : String(err)) + ")"
		};
	}
	try {
		return buildFromWorkbook(book, file, ctx);
	} catch (err) {
		return {
			rows: [],
			warning: "The log could not be read (" + (err instanceof Error ? err.message : String(err)) + ")"
		};
	} finally {
		book.release();
	}
}
function buildFromWorkbook(book, file, ctx) {
	const asOf = Math.floor(ctx.refreshedAt);
	const reg = book.readTable("ProjectRegister");
	if (!reg) return {
		rows: [],
		warning: "The table ProjectRegister was not found in the log"
	};
	const progTable = book.readTable("ProjectProgress");
	const prog = progTable && progTable.rows.length > 0 ? new Rec(progTable.columns, progTable.rows[0]) : null;
	const P = (name) => prog ? prog.field(name) : void 0;
	const name0 = toText(P("Project Name"));
	const projName = name0 !== "" ? name0 : nameWithoutExtension(file.name);
	const eng0 = toText(P("Engineer"));
	const eng = eng0 === "" ? "(Engineer not set)" : eng0.split(" ").filter((part) => part !== "").join(" ");
	const base = () => {
		const row = blankRow();
		row["Project Key"] = file.name;
		row.Project = projName;
		row["Project Code"] = toText(P("Project Code"));
		row.Contractor = toText(P("Contractor"));
		row.Engineer = eng;
		row["File Modified"] = file.modified;
		row["Refreshed At"] = ctx.refreshedAt;
		return row;
	};
	const rows = [];
	const projRow = base();
	projRow.Record = "Project";
	projRow["Contract Value"] = toNum(P("Contract Value"));
	projRow["Approved VO"] = toNum(P("Approved VO"));
	projRow["Revised Value"] = toNum(P("Revised Value"));
	projRow["VO Count"] = toNum(P("VO Count"));
	projRow["Contract Start"] = toDate(P("Contract Start"));
	projRow["Revised Completion"] = toDate(P("Revised Completion"));
	projRow["Time Elapsed"] = toNum(P("Time Elapsed"));
	projRow["Progress Actual"] = toNum(P("Progress Actual"));
	projRow["Progress Planned"] = toNum(P("Progress Planned"));
	projRow["Progress Week"] = toDate(P("Progress Week"));
	projRow["Progress Status"] = toText(P("Progress Status"));
	projRow["Weekly Rows"] = toNum(P("Weekly Rows"));
	projRow["Latest Issue"] = toText(P("Latest Issue"));
	projRow["Contract Check"] = toText(P("Contract Check"));
	projRow["Sent To From"] = sentToFrom(book);
	rows.push(finish(projRow));
	const links = registerLinks(book, file.folderPath);
	const regRecs = records(reg);
	for (let i = 0; i < regRecs.length; i++) {
		const r = regRecs[i];
		if (toText(r.field("Transmittal Number")) === "") continue;
		const regRow = 11 + i;
		const broken = r.hasError();
		const typ = toText(r.field("Type"));
		const wf0 = toText(r.field("Workflow"));
		const wf = wf0 !== "" ? wf0 : typ === "NCR" ? CONTRACTOR_ACTION : "";
		const recv = toDate(r.field("Received Date"));
		const resp = toDate(r.field("Response Date"));
		const due = toDate(r.field("Due Date"));
		const rd = toNum(r.field("Review Days"));
		const latest = toNum(r.field("Latest Rev"));
		const np = toText(r.field("Next Party"));
		let link = toText(r.field("Document Link"));
		for (const candidate of links) if (candidate.row === regRow) {
			link = candidate.url;
			break;
		}
		const out = sentToOf(toText(r.field("Sent To"))) || sentToOf(np);
		const reply = resp !== null && recv !== null && wf !== "Contractor Action" && rd !== null && rd >= 1 ? resp - recv : null;
		const onTime = reply === null || out !== "" ? null : due !== null && resp !== null && resp <= due ? 1 : 0;
		const st = stateOf(latest, wf, np, due, resp, recv, asOf);
		const row = base();
		row.Record = "Submittal";
		row.Type = typ;
		row.Workflow = wf;
		row["Transmittal Number"] = toText(r.field("Transmittal Number"));
		row.Rev = toText(r.field("Rev"));
		row.Subject = toText(r.field("Subject / Description"));
		row.Discipline = toText(r.field("Discipline"));
		row["Received Date"] = recv;
		row["Response Date"] = resp;
		row.Decision = toText(r.field("Decision"));
		row["Review Days"] = rd;
		row["Due Date"] = due;
		row["Next Party"] = np;
		row["Latest Rev"] = latest;
		row["Data Check"] = broken ? "Broken formula in the log" : toText(r.field("Data Check"));
		row["Document Link"] = link;
		row["Reply Days"] = reply;
		row["On Time"] = onTime;
		row.State = st.state;
		row["State Days"] = st.days;
		row["Sent To"] = out;
		rows.push(finish(row));
	}
	const WEEKLY_ANY = [
		"Week Ending",
		"Planned",
		"Actual",
		"Main Issue",
		"Check"
	];
	const wkRecs = records(book.readTable("ProjectWeekly")).filter((w) => WEEKLY_ANY.some((c) => toText(w.field(c)) !== ""));
	const BLANK_WEEK = 2;
	const weekKey = (w) => {
		const d = toDate(w.field("Week Ending"));
		return d === null ? BLANK_WEEK : d;
	};
	wkRecs.slice().sort((a, b) => weekKey(a) - weekKey(b)).forEach((w, i) => {
		const row = base();
		row.Record = "Weekly";
		row["Received Date"] = toDate(w.field("Week Ending"));
		row.Planned = toNum(w.field("Planned"));
		row.Actual = toNum(w.field("Actual"));
		row.Subject = toText(w.field("Main Issue"));
		row.Decision = toText(w.field("Status"));
		row["Data Check"] = toText(w.field("Check"));
		row.Seq = i + 1;
		rows.push(finish(row));
	});
	records(book.readTable("ProjectVO")).filter((v) => toText(v.field("VO No")) !== "" || toNum(v.field("Amount")) !== null).forEach((v, i) => {
		const row = base();
		row.Record = "VO";
		row["Transmittal Number"] = toText(v.field("VO No"));
		row.Subject = toText(v.field("Description"));
		row["Received Date"] = toDate(v.field("Approval Date"));
		row.Amount = toNum(v.field("Amount"));
		row["Data Check"] = toText(v.field("Check"));
		row.Seq = i + 1;
		rows.push(finish(row));
	});
	return {
		rows,
		warning: null
	};
}
// src/core/transform/unify.ts
/**
* Which files of the folder are engineer logs:
*   Text.Lower([Extension]) = ".xlsx" and not Text.StartsWith([Name], "~$") and not Text.StartsWith([Name], "_")
*/
function isLogFileName(name) {
	return name.toLowerCase().endsWith(".xlsx") && name.indexOf("~$") !== 0 && name.indexOf("_") !== 0;
}
var lower$2 = (value) => value === null ? "" : String(value).toLowerCase();
/**
*   SortKey = (if Project then "1" else if Submittal then "2" else if Weekly then "3" else "4")
*     & "|" & (if Project then Text.Lower([Project])
*              else if Submittal then Text.Lower([Engineer]) & "|" & Text.Lower([Project Key])
*              else Text.Lower([Project Key]))
*     & "|" & (if Submittal then (if [Received Date] = null then "1900-01-01" else Date.ToText([Received Date], "yyyy-MM-dd"))
*              else Text.PadStart(Text.From(if [Seq] = null then 0 else [Seq]), 5, "0"))
*/
function sortKey(row) {
	const kind = row.Record === "Project" ? "1" : row.Record === "Submittal" ? "2" : row.Record === "Weekly" ? "3" : "4";
	const group = row.Record === "Project" ? lower$2(row.Project) : row.Record === "Submittal" ? lower$2(row.Engineer) + "|" + lower$2(row["Project Key"]) : lower$2(row["Project Key"]);
	let last;
	if (row.Record === "Submittal") {
		const received = row["Received Date"];
		last = typeof received === "number" ? serialToIsoDate(received) : "1900-01-01";
	} else {
		const text = numberToText(typeof row.Seq === "number" ? row.Seq : 0);
		last = text.length >= 5 ? text : "00000".slice(text.length) + text;
	}
	return kind + "|" + group + "|" + last;
}
/** Ordinal text comparison (by UTF-16 code unit), as Table.Sort compares the key. */
function compareOrdinal(a, b) {
	return a < b ? -1 : a > b ? 1 : 0;
}
/** Sorts rows by the sort key. Rows with equal keys keep their order (file order, then row order in the log). */
function sortUnified(rows) {
	return rows.map((row) => ({
		row,
		key: sortKey(row)
	})).sort((a, b) => compareOrdinal(a.key, b.key)).map((entry) => entry.row);
}
// src/core/engine/excelFns.ts
var MS_PER_DAY$1 = 864e5;
var EXCEL_EPOCH_UTC$1 = Date.UTC(1899, 11, 30);
/** Key for comparing text the way Excel does (=, MATCH, COUNTIF ignore case). */
function ci(text) {
	return text.toLowerCase();
}
function serialToDate(serial) {
	return new Date(EXCEL_EPOCH_UTC$1 + Math.round(serial * MS_PER_DAY$1));
}
var DAYS = [
	"Sun",
	"Mon",
	"Tue",
	"Wed",
	"Thu",
	"Fri",
	"Sat"
];
var MONTHS = [
	"January",
	"February",
	"March",
	"April",
	"May",
	"June",
	"July",
	"August",
	"September",
	"October",
	"November",
	"December"
];
var two = (n) => n < 10 ? "0" + n : String(n);
/** TEXT(serial, format) for date formats: ddd, dd, mmm, mmmm, yyyy, hh, mm (minutes after hh). */
function textDate(serial, format) {
	const d = serialToDate(serial);
	let afterHour = false;
	return format.replace(/dddd|ddd|dd|mmmm|mmm|mm|yyyy|hh/g, (token) => {
		switch (token) {
			case "ddd": return DAYS[d.getUTCDay()];
			case "dd": return two(d.getUTCDate());
			case "mmmm": return MONTHS[d.getUTCMonth()];
			case "mmm": return MONTHS[d.getUTCMonth()].slice(0, 3);
			case "yyyy": return String(d.getUTCFullYear());
			case "hh":
				afterHour = true;
				return two(d.getUTCHours());
			case "mm": return afterHour ? two(d.getUTCMinutes()) : two(d.getUTCMonth() + 1);
			default: return token;
		}
	});
}
// src/core/engine/completed.ts
/** Names and keys compare without case and without outer spaces. */
var key = (text) => ci(text.trim());
var text$1 = (value) => typeof value === "string" ? value : value === null || value === void 0 ? "" : String(value);
/** "29 Dec 2026". */
var fullDay = (day) => String(Number(textDate(day, "dd"))) + " " + textDate(day, "mmm yyyy");
/**
* What becomes of each row of the Completed sheet, in its order.
*
* A row is not taken when no log is for it, when earlier rows already took every log it names
* (the first row counts, whichever way the project is spelled), or when its day is too early:
* most of the entries of its logs were received after it. Such a day is a slip (2025 typed for
* 2026), and taking it would take the project away from its engineer for the months he worked on
* it. One stray old entry in the log (2006 typed for 2026) does not change that verdict, which
* is why the entries are counted and not only the earliest one looked at.
*/
function completedFates(rows, completed) {
	if (!completed || completed.length === 0) return [];
	const logs = /* @__PURE__ */ new Map();
	const byName = /* @__PURE__ */ new Map();
	const received = /* @__PURE__ */ new Map();
	for (const r of rows) {
		const k = key(text$1(r["Project Key"]));
		if (k === "") continue;
		if (r.Record === "Project") {
			if (logs.has(k)) continue;
			const log = {
				key: k,
				name: text$1(r.Project)
			};
			logs.set(k, log);
			const same = byName.get(key(log.name));
			if (same) same.push(log);
			else byName.set(key(log.name), [log]);
		} else if (r.Record === "Submittal" || r.Record === "Weekly") {
			const day = r["Received Date"];
			if (typeof day !== "number" || !Number.isFinite(day)) continue;
			const list = received.get(k);
			if (list) list.push(Math.floor(day));
			else received.set(k, [Math.floor(day)]);
		}
	}
	const namedBy = (project) => {
		const k = key(project);
		const same = byName.get(k);
		if (same) return same;
		const one = logs.get(k) ?? logs.get(k + ".xlsx");
		return one ? [one] : [];
	};
	const taken = /* @__PURE__ */ new Set();
	return completed.map((row) => {
		const named = namedBy(row.project);
		const free = named.filter((log) => !taken.has(log.key));
		const day = typeof row.on === "number" && Number.isFinite(row.on) ? Math.floor(row.on) : null;
		let entries = 0;
		let entriesAfter = 0;
		for (const log of free) for (const d of received.get(log.key) ?? []) {
			entries++;
			if (day !== null && d > day) entriesAfter++;
		}
		const reason = day === null ? "no day" : named.length === 0 ? "no log" : free.length === 0 ? "repeated" : entriesAfter * 2 > entries ? "too early" : null;
		if (reason === null) for (const log of free) taken.add(log.key);
		return {
			row,
			named,
			logs: free,
			entries,
			entriesAfter,
			applied: reason === null,
			reason
		};
	});
}
/** The logs that are handed over, by key in lower case, whether the day has come or not. */
function handedOverByKey(rows, completed) {
	const out = /* @__PURE__ */ new Map();
	for (const fate of completedFates(rows, completed)) {
		if (!fate.applied) continue;
		for (const log of fate.logs) out.set(log.key, {
			name: log.name,
			on: Math.floor(fate.row.on),
			note: fate.row.note.trim()
		});
	}
	return out;
}
// src/core/inputs/check.ts
var lower$1 = (text) => text.trim().toLowerCase();
/**
* Notes for the page. Ratings are looked at for the three months the Engineers page can score as
* of `asOf` (this month and the two before it): an older rating of an engineer who has left is not
* a mistake.
*/
function checkInputsAgainstLogs(inputs, rows, asOf) {
	const notes = [];
	const inLogs = Object.create(null);
	for (const row of rows) {
		const name = typeof row.Engineer === "string" ? row.Engineer.trim() : "";
		if (name !== "" && inLogs[lower$1(name)] === void 0) inLogs[lower$1(name)] = name;
	}
	const names = Object.keys(inLogs);
	const known = Object.create(null);
	for (const name of names) known[name] = true;
	for (const handover of inputs.handovers ?? []) if (handover.engineer.trim() !== "") known[lower$1(handover.engineer)] = true;
	if (names.length === 0) return notes;
	const addressed = Object.create(null);
	for (const entry of inputs.directory) if ((entry.mail + entry.mail2).trim() !== "") addressed[lower$1(entry.engineer)] = true;
	const noAddress = names.filter((name) => !addressed[name]).map((name) => inLogs[name]);
	if (noAddress.length > 0) notes.push("No e-mail address in the Engineers sheet for " + noAddress.join(", ") + " (Remind has no address to write to)");
	const iso = serialToIsoDate(asOf);
	const from = dateToSerial(Number(iso.slice(0, 4)), Number(iso.slice(5, 7)) - 2, 1);
	const unknown = [];
	for (const rating of inputs.ratings) {
		if (rating.engineer === "" || rating.month === null || rating.month < from) continue;
		if (rating.reviewQuality === null && rating.siteInspection === null && rating.contractor === null && rating.qualitySafety === null && rating.discipline === null) continue;
		if (!known[lower$1(rating.engineer)] && unknown.indexOf(rating.engineer) === -1) unknown.push(rating.engineer);
	}
	if (unknown.length > 0) notes.push("Ratings sheet: no log has an engineer named " + unknown.join(", ") + ", so the rating is not counted (check the spelling)");
	const projects = Object.create(null);
	for (const row of rows) {
		if (typeof row.Project === "string" && row.Project.trim() !== "") projects[lower$1(row.Project)] = true;
		const key = typeof row["Project Key"] === "string" ? lower$1(row["Project Key"]) : "";
		if (key !== "") projects[key] = true;
	}
	const projectKnown = (name) => projects[lower$1(name)] === true || projects[lower$1(name) + ".xlsx"] === true;
	const listed = Object.create(null);
	for (const entry of inputs.directory) listed[lower$1(entry.engineer)] = true;
	const lostProjects = [];
	const lostEngineers = [];
	for (const handover of inputs.handovers ?? []) {
		if (!projectKnown(handover.project) && lostProjects.indexOf(handover.project) === -1) lostProjects.push(handover.project);
		if (!listed[lower$1(handover.engineer)] && lostEngineers.indexOf(handover.engineer) === -1) lostEngineers.push(handover.engineer);
	}
	if (lostProjects.length > 0) notes.push("Handovers sheet: no log is for " + lostProjects.join(", ") + ", so the row is not applied (check the spelling)");
	if (lostEngineers.length > 0) notes.push("Handovers sheet: " + lostEngineers.join(", ") + (lostEngineers.length === 1 ? " is" : " are") + " not on the Engineers sheet");
	const noLog = [];
	for (const fate of completedFates(rows, inputs.completed)) {
		const typed = fate.row.project.trim();
		const name = fate.named.length > 0 ? fate.named[0].name : typed;
		const entries = (n) => n === 1 ? "1 entry" : String(n) + " entries";
		if (fate.reason === "no log") {
			if (noLog.indexOf(typed) === -1) noLog.push(typed);
		} else if (fate.reason === "repeated") notes.push("Completed sheet: " + name + " is written twice (the second time as \"" + typed + "\"); the first row counts");
		else if (fate.reason === "too early") {
			const share = fate.entriesAfter === fate.entries ? "every entry" : String(fate.entriesAfter) + " of the " + String(fate.entries) + " entries";
			notes.push("Completed sheet: " + name + " is written as handed over on " + fullDay(fate.row.on) + ", before " + share + " of its log, so the row is not applied (check the date)");
		} else if (fate.entriesAfter > 0) notes.push("Completed sheet: " + entries(fate.entriesAfter) + " of the log of " + name + (fate.entriesAfter === 1 ? " was" : " were") + " received after " + fullDay(fate.row.on) + ", the day it was handed over, and " + (fate.entriesAfter === 1 ? "is" : "are") + " counted for nobody (check the date)");
	}
	if (noLog.length > 0) notes.push("Completed sheet: no log is for " + noLog.join(", ") + ", so the row is not applied (check the spelling)");
	return notes;
}
// src/core/inputs/lock.ts
function lockInputs(inputs, rows) {
	const months = new Set(rows.map((row) => firstOfMonth(row.month)));
	const kept = (inputs.locked ?? []).filter((row) => !months.has(firstOfMonth(row.month)));
	return writeInputs({
		settings: inputs.settings,
		logsFolder: inputs.logsFolder,
		directory: inputs.directory,
		ratings: inputs.ratings,
		actions: inputs.actions,
		contacts: inputs.contacts,
		web: inputs.web,
		handovers: inputs.handovers,
		completed: inputs.completed,
		locked: kept.concat(rows)
	});
}
// src/core/inputs/prepare.ts
var lower = (text) => text.trim().toLowerCase();
/** Names in the order they are first met, compared without regard to case. */
function distinct(names) {
	const seen = Object.create(null);
	const out = [];
	for (const name of names) {
		const clean = name.trim();
		if (clean === "" || seen[lower(clean)]) continue;
		seen[lower(clean)] = true;
		out.push(clean);
	}
	return out;
}
var byName = (a, b) => lower(a) < lower(b) ? -1 : lower(a) > lower(b) ? 1 : 0;
var text = (value) => typeof value === "string" ? value : "";
function prepareInputs(inputs, rows, asOf) {
	const projectRows = rows.filter((row) => row.Record === "Project");
	const inLogs = distinct(projectRows.map((row) => text(row.Project))).sort(byName);
	const known = inputs.contacts ?? [];
	const hasContact = Object.create(null);
	for (const contact of known) hasContact[lower(contact.project)] = true;
	const contacts = known.concat(inLogs.filter((name) => !hasContact[lower(name)]).map((project) => ({
		project,
		clientName: "",
		office: "",
		client: ""
	})));
	const projects = contacts.map((contact) => contact.project);
	const engineers = distinct(projectRows.map((row) => text(row.Engineer))).sort(byName);
	const listed = Object.create(null);
	for (const entry of inputs.directory) listed[lower(entry.engineer)] = true;
	const newEngineers = engineers.filter((name) => !listed[lower(name)]);
	const directory = inputs.directory.concat(newEngineers.map((engineer) => ({
		engineer,
		mail: "",
		mail2: ""
	})));
	const month = firstOfMonth(asOf);
	const hasRow = Object.create(null);
	for (const rating of inputs.ratings) if (rating.month === month) hasRow[lower(rating.engineer)] = true;
	const handedOver = handedOverByKey(rows, inputs.completed);
	const holding = Object.create(null);
	for (const row of projectRows) {
		const done = handedOver.get(lower(text(row["Project Key"])).trim());
		if (done === void 0 || done.on >= month) holding[lower(text(row.Engineer))] = true;
	}
	const ahead = engineers.filter((name) => holding[lower(name)] && !hasRow[lower(name)]).map((engineer) => ({
		month,
		engineer,
		reviewQuality: null,
		siteInspection: null,
		contractor: null,
		qualitySafety: null,
		discipline: null,
		comment: ""
	}));
	return {
		bytes: writeInputs({
			settings: inputs.settings,
			logsFolder: inputs.logsFolder,
			directory,
			ratings: inputs.ratings.concat(ahead),
			actions: inputs.actions,
			contacts,
			web: inputs.web,
			handovers: inputs.handovers,
			locked: inputs.locked,
			completed: inputs.completed
		}),
		newEngineers,
		preparedRows: ahead.length,
		month,
		projects
	};
}
// src/core/transform/time.ts
var MS_PER_DAY = 864e5;
var EXCEL_EPOCH_UTC = Date.UTC(1899, 11, 30);
var DASHBOARD_TIME_ZONE = "Asia/Amman";
/** An instant -> the Excel serial of its wall-clock date and time in the given time zone. */
function instantToLocalSerial(instant, timeZone = DASHBOARD_TIME_ZONE) {
	const parts = new Intl.DateTimeFormat("en-GB", {
		timeZone,
		year: "numeric",
		month: "2-digit",
		day: "2-digit",
		hour: "2-digit",
		minute: "2-digit",
		second: "2-digit",
		hour12: false
	}).formatToParts(instant);
	const get = (type) => {
		for (const p of parts) if (p.type === type) return parseInt(p.value, 10);
		return 0;
	};
	const hour = get("hour") % 24;
	return (Date.UTC(get("year"), get("month") - 1, get("day"), hour, get("minute"), get("second")) - EXCEL_EPOCH_UTC) / MS_PER_DAY;
}
/** ISO timestamp -> local serial, or null when there is no usable timestamp. */
function isoToLocalSerial(iso, timeZone = DASHBOARD_TIME_ZONE) {
	if (!iso) return null;
	const instant = new Date(iso);
	return Number.isNaN(instant.getTime()) ? null : instantToLocalSerial(instant, timeZone);
}
// src/data/live/LiveDashboardSource.ts
function message(err) {
	return err instanceof Error ? err.message : String(err);
}
var LiveDashboardSource = class {
	refreshSeconds;
	/** What the last successful load() did. */
	lastRefresh = null;
	options;
	inputsMarker = null;
	inputs = null;
	inputsName = "The inputs file";
	folderAddress = "";
	folder = null;
	logs = Object.create(null);
	running = null;
	constructor(options) {
		this.options = options;
		this.refreshSeconds = options.refreshSeconds ?? 60;
	}
	/** Reads what changed and returns the whole dashboard data. Calls that overlap share one run. */
	load() {
		if (!this.running) this.running = this.refresh().then((data) => {
			this.running = null;
			return data;
		}, (err) => {
			this.running = null;
			throw err;
		});
		return this.running;
	}
	/**
	* A copy of the inputs workbook made ready for the logs of this moment. Everything is read
	* again first, so the copy holds what was last saved in the workbook. Nothing is written: the
	* bytes go to the caller, and the browser saves them like any download.
	*/
	async preparedInputs() {
		const data = await this.load();
		const inputs = this.inputs;
		if (inputs === null) throw new Error("The dashboard inputs file could not be read");
		return {
			...prepareInputs(inputs, data.rows, data.asOf),
			fileName: this.inputsName
		};
	}
	/**
	* "Lock month": the inputs workbook read again at this moment, with the locked rows of the
	* month(s) in `rows` replaced and everything else kept. Nothing is written: the bytes go to the
	* caller, and the user puts the copy in place of the workbook by hand.
	*/
	async lockedInputs(rows) {
		const listed = await this.options.inputs.list();
		if (listed.length === 0) throw new Error("The dashboard inputs file was not found");
		const file = listed[0];
		const book = openWorkbook(await this.options.inputs.download(file));
		let inputs;
		try {
			inputs = readInputs(book);
		} finally {
			book.release();
		}
		return {
			bytes: lockInputs(inputs, rows),
			fileName: file.name,
			notes: inputs.problems
		};
	}
	async readInputsIfChanged() {
		const listed = await this.options.inputs.list();
		if (listed.length === 0) throw new Error("The dashboard inputs file was not found");
		const file = listed[0];
		this.inputsName = file.name;
		const marker = file.etag ?? file.modified ?? "";
		if (this.inputs !== null && marker !== "" && marker === this.inputsMarker) return false;
		const book = openWorkbook(await this.options.inputs.download(file));
		try {
			this.inputs = readInputs(book);
		} finally {
			book.release();
		}
		this.inputsMarker = marker;
		return true;
	}
	async refresh() {
		const say = (progress) => {
			if (this.options.onProgress) this.options.onProgress(progress);
		};
		say({ step: "inputs" });
		const inputsRead = await this.readInputsIfChanged();
		const inputs = this.inputs;
		if (inputs === null) throw new Error("The dashboard inputs file could not be read");
		if (inputs.logsFolder === "") throw new Error("The inputs file does not give the address of the logs folder (setting LogsFolder)");
		if (this.folder === null || this.folderAddress !== inputs.logsFolder) {
			this.folder = this.options.logsFolder(inputs.logsFolder);
			this.folderAddress = inputs.logsFolder;
			this.logs = Object.create(null);
		}
		const folder = this.folder;
		say({ step: "list" });
		const listed = (await folder.list()).filter((file) => isLogFileName(file.name)).sort((a, b) => a.name.toLowerCase() < b.name.toLowerCase() ? -1 : a.name.toLowerCase() > b.name.toLowerCase() ? 1 : 0);
		const warnings = [];
		const downloaded = [];
		const next = Object.create(null);
		const cache = this.options.cache;
		const inHand = (file) => {
			const known = this.logs[file.id];
			const marker = file.etag ?? "";
			return known !== void 0 && marker !== "" && known.file.etag === marker && !known.unreadable;
		};
		const toRead = listed.filter((file) => !inHand(file)).length;
		let reading = 0;
		for (const file of listed) {
			const known = this.logs[file.id];
			const marker = file.etag ?? "";
			if (inHand(file)) {
				next[file.id] = known;
				continue;
			}
			reading++;
			say({
				step: "log",
				index: reading,
				total: toRead,
				name: file.name
			});
			let data = null;
			if (!known && cache && marker !== "") {
				const kept = await cache.get(file.id);
				if (kept && kept.etag === marker) data = kept.data;
			}
			if (data === null) try {
				data = await folder.download(file);
				downloaded.push(file.name);
				if (cache && marker !== "") await cache.put(file.id, {
					etag: marker,
					data
				});
			} catch (err) {
				if (known) {
					next[file.id] = known;
					warnings.push({
						file: file.name,
						message: "Its latest version could not be downloaded, so the previous one is shown. " + message(err)
					});
				} else warnings.push({
					file: file.name,
					message: message(err)
				});
				continue;
			}
			next[file.id] = {
				file,
				data,
				built: null
			};
		}
		const removed = Object.keys(this.logs).filter((id) => next[id] === void 0).map((id) => this.logs[id].file.name);
		this.logs = next;
		if (cache) await cache.keepOnly(listed.map((file) => file.id));
		say({ step: "build" });
		if (this.options.onProgress) await new Promise((resolve) => setTimeout(resolve, 0));
		const refreshedAt = instantToLocalSerial((this.options.now ?? (() => /* @__PURE__ */ new Date()))());
		const asOf = Math.floor(refreshedAt);
		const all = [];
		for (const file of listed) {
			const entry = this.logs[file.id];
			if (!entry) continue;
			if (entry.built === null || entry.built.asOf !== asOf) {
				const result = buildFile({
					name: entry.file.name,
					folderPath: inputs.logsFolder,
					modified: isoToLocalSerial(entry.file.modified),
					data: entry.data
				}, { refreshedAt });
				entry.built = {
					asOf,
					rows: result.rows,
					warning: result.warning
				};
				entry.unreadable = result.warning !== null && result.rows.length === 0;
			}
			if (entry.built.warning !== null) warnings.push({
				file: entry.file.name,
				message: entry.built.warning
			});
			for (const row of entry.built.rows) all.push(row["Refreshed At"] === refreshedAt ? row : {
				...row,
				"Refreshed At": refreshedAt
			});
		}
		const notes = inputs.problems.concat(warnings.length === 0 ? checkInputsAgainstLogs(inputs, all, asOf) : []);
		if (notes.length > 0) warnings.unshift({
			file: this.inputsName,
			message: notes.join(" · "),
			kind: "inputs"
		});
		this.lastRefresh = {
			at: refreshedAt,
			logs: listed.length,
			downloaded,
			removed,
			inputsRead
		};
		return {
			rows: sortUnified(all),
			asOf,
			settings: inputs.settings,
			directory: inputs.directory,
			ratings: inputs.ratings,
			actions: inputs.actions,
			contacts: inputs.contacts,
			web: inputs.web,
			handovers: inputs.handovers,
			locked: inputs.locked,
			completed: inputs.completed,
			warnings,
			mode: "live"
		};
	}
};
// tools/mobile/cloud.ts
/** Versions this job sent begin so; the computer's do not. */
var MINE = "cloud-";
/** The computer sends every five minutes: within this time of its last word it is on. */
var COMPUTER_MINUTES = 8;
async function cloudOnce(options) {
	const { logs, key, now } = options;
	const files = (await logs.list()).filter((file) => isLogFileName(file.name));
	if (files.length === 0) throw new Error("There is no log in the folder; nothing was sent.");
	const day = now().toLocaleDateString("en-CA", { timeZone: "Asia/Amman" });
	const marks = files.map((f) => [
		f.name,
		f.size,
		f.modified
	].join("|")).sort();
	const version = MINE + await sha256Hex(JSON.stringify([
		2,
		day,
		marks
	]));
	const held = await options.held(version);
	if (held === null) throw new Error("The computer has not sent any figures yet.");
	if (held.body === null) {
		if (await options.send(version, null)) return "same";
		throw new Error("The server did not take the word.");
	}
	if (held.version.indexOf(MINE) !== 0 && now().getTime() - new Date(held.seen_at).getTime() < COMPUTER_MINUTES * 6e4) return "computer";
	const last = unpackSnapshot(await open(held.body, key));
	const book = writeInputs({
		settings: last.settings,
		logsFolder: options.address(),
		directory: last.directory,
		ratings: last.ratings,
		actions: last.actions,
		contacts: last.contacts,
		web: last.web,
		handovers: last.handovers,
		locked: last.locked,
		completed: last.completed
	});
	const data = await new LiveDashboardSource({
		inputs: {
			label: "Inputs",
			list: async () => [{
				id: "inputs",
				name: "Inputs.xlsx",
				folder: "",
				size: book.length,
				modified: null,
				etag: "last"
			}],
			download: async () => book
		},
		logsFolder: () => logs,
		now
	}).load();
	if (!data.rows.some((row) => row.Record === "Project")) throw new Error("No log could be read; nothing was sent.");
	const whole = data.warnings.every((warning) => warning.kind === "inputs");
	if (!await options.send(whole ? version : MINE + newSecret(), await seal(packSnapshot(trimForMobile(data)), key))) throw new Error("The server did not take the figures.");
	return "sent";
}
// tools/mobile/sharedFolder.ts
var SharedFolderSource = class {
	label = "Shared folder";
	link;
	fetchLike;
	cookies = /* @__PURE__ */ new Map();
	site = "";
	place = "";
	constructor(link, fetchLike = (url, init) => fetch(url, init)) {
		this.link = link;
		this.fetchLike = fetchLike;
	}
	async get(url, what, accept = "*/*") {
		let reply;
		try {
			reply = await this.fetchLike(url, {
				method: "GET",
				redirect: "manual",
				headers: {
					accept,
					cookie: Array.from(this.cookies, ([k, v]) => k + "=" + v).join("; "),
					"user-agent": "Mozilla/5.0 (compatible; read-only)"
				},
				signal: AbortSignal.timeout(6e4)
			});
		} catch {
			throw new Error("No answer for " + what + ".");
		}
		for (const cookie of reply.headers.getSetCookie()) {
			const pair = cookie.split(";")[0];
			this.cookies.set(pair.slice(0, pair.indexOf("=")), pair.slice(pair.indexOf("=") + 1));
		}
		return reply;
	}
	async list() {
		let url = this.link;
		let id = null;
		for (let hop = 0; hop < 8 && id === null; hop++) {
			const reply = await this.get(url, "the link");
			const next = reply.headers.get("location");
			if (next === null) throw new Error("The link did not open the folder (" + reply.status + ").");
			const to = new URL(next, url);
			if (to.origin !== new URL(this.link).origin) throw new Error("The link asks for a sign-in.");
			url = to.href;
			id = to.searchParams.get("id");
		}
		if (id === null) throw new Error("The link did not open the folder.");
		await this.get(url, "the folder page");
		this.site = new URL(url).origin + id.split("/").slice(0, 3).join("/");
		this.place = new URL(url).origin + id;
		const folder = encodeURIComponent(id.replace(/'/g, "''"));
		const reply = await this.get(this.site + "/_api/web/GetFolderByServerRelativePath(decodedurl='" + folder + "')/Files?$select=Name,Length,TimeLastModified,UniqueId&$top=1000", "the list", "application/json;odata=nometadata");
		if (reply.status !== 200) throw new Error("The folder could not be listed (" + reply.status + ").");
		const { value } = await reply.json();
		return value.map((f) => {
			const modified = new Date(f.TimeLastModified).toISOString();
			return {
				id: f.UniqueId,
				name: f.Name,
				folder: "",
				size: Number(f.Length),
				modified,
				etag: modified + "|" + f.Length
			};
		});
	}
	/** The plain address of the folder, once it has been listed. */
	address() {
		return this.place;
	}
	async download(file) {
		const reply = await this.get(this.site + "/_api/web/GetFileById('" + file.id + "')/$value", "a file");
		if (reply.status !== 200) throw new Error("A file could not be downloaded (" + reply.status + ").");
		return new Uint8Array(await reply.arrayBuffer());
	}
};
// tools/mobile/cloudCli.ts
async function main() {
	const packed = (process.env.SYNC_SECRET ?? "").trim();
	if (packed === "") throw new Error("The secret SYNC_SECRET is not there yet.");
	let secret;
	try {
		secret = JSON.parse(Buffer.from(packed, "base64").toString("utf8"));
	} catch {
		throw new Error("The secret SYNC_SECRET was not pasted whole.");
	}
	const reader = await phoneKeys(secret.phone);
	const writer = await phoneKeys(secret.write);
	const call = async (name, body) => {
		const reply = await fetch(secret.url + "/rest/v1/rpc/" + name, {
			method: "POST",
			headers: {
				"Content-Type": "application/json",
				apikey: secret.key
			},
			body: JSON.stringify(body),
			signal: AbortSignal.timeout(6e4)
		}).catch(() => null);
		if (reply === null || !reply.ok) throw new Error("The server answered " + (reply === null ? "nothing" : reply.status) + ".");
		return reply.json();
	};
	const logs = new SharedFolderSource(secret.link);
	return cloudOnce({
		logs,
		address: () => logs.address(),
		key: reader.data,
		now: () => /* @__PURE__ */ new Date(),
		held: async (known) => await call("get_snapshot", {
			p_token: reader.token,
			p_known: known
		}),
		send: async (version, body) => await call("put_snapshot", {
			p_token: writer.token,
			p_version: version,
			p_body: body
		}) === true
	});
}
var SAY = {
	computer: "The computer is on and sending.",
	same: "Nothing changed.",
	sent: "New figures sent."
};
/** Only sentences written here reach the public log; any other error stays a bare word. */
var OURS = /^(The |There |No |A file )[^/\\]{0,90}\.$/;
main().then((did) => console.log(SAY[did]), (err) => {
	const text = err instanceof Error ? err.message : "";
	console.log("FAILED. " + (OURS.test(text) ? text : "Unexpected."));
	process.exitCode = 1;
});
export {};
