const loc = process.argv[2];
const r = await fetch(loc, { redirect: 'manual' });
console.log(r.status, r.headers.get('location'));
const t = await r.text(); console.log(t.length); console.log(t.slice(0, 6000));
