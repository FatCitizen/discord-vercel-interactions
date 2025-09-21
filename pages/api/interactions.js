import nacl from 'tweetnacl';


export const config = { api: { bodyParser: false } }; // DO NOT parse body automatically
const enc = new TextEncoder();


function fromHex(hex) {
if (!hex) return null;
if (hex.startsWith('0x')) hex = hex.slice(2);
return Buffer.from(hex, 'hex');
}


export default async function handler(req, res) {
try {
if (req.method !== 'POST') {
return res.status(401).send('invalid request signature');
}


const signature = req.headers['x-signature-ed25519'];
const timestamp = req.headers['x-signature-timestamp'];
const publicKeyHex = process.env.DISCORD_PUBLIC_KEY;


if (!publicKeyHex) return res.status(500).send('missing DISCORD_PUBLIC_KEY');
if (!signature || !timestamp) return res.status(401).send('missing signature headers');


// Read RAW body exactly as received
const chunks = [];
for await (const c of req) chunks.push(c);
const bodyText = Buffer.concat(chunks).toString('utf8');


// Verify signature BEFORE parsing JSON
const ok = nacl.sign.detached.verify(
enc.encode(timestamp + bodyText),
fromHex(signature),
fromHex(publicKeyHex)
);
if (!ok) return res.status(401).send('bad signature');


const json = JSON.parse(bodyText);


// PING → PONG
if (json.type === 1) return res.status(200).json({ type: 1 });


// Slash commands
if (json.type === 2) {
const name = json.data?.name;


if (name === 'ping') {
return res.status(200).json({ type: 4, data: { content: '🏓 Pong!' } });
}


if (name === 'say') {
const text = json.data?.options?.find(o => o.name === 'text')?.value || '';
return res.status(200).json({ type: 4, data: { content: text || 'Nothing to say 🤐' } });
}


if (name === 'help') {
return res.status(200).json({ type: 4, data: { content: 'Commands: `/ping`, `/say <text>`, `/help`' } });
}
}


return res.status(400).send('unhandled');
} catch (e) {
return res.status(500).send('internal error');
}
}
