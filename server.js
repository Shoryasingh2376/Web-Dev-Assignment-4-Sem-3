require('dotenv').config();
const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { Server } = require('socket.io');
const { createServer } = require('node:http');
const { EventEmitter } = require('node:events');
const { DatabaseSync } = require('node:sqlite');
const path = require('node:path');
const app = express();
const server = createServer(app);
const io = new Server(server);
const secret = process.env.JWT_SECRET;
if (!secret || secret.length < 32) throw new Error('Set JWT_SECRET to at least 32 characters in .env');
const db = new DatabaseSync(process.env.DB_PATH || path.join(__dirname, 'secureconnect.sqlite'));
db.exec(`PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT NOT NULL, email TEXT UNIQUE NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user');
CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, owner INTEGER NOT NULL REFERENCES users(id), title TEXT NOT NULL, content TEXT NOT NULL, createdAt TEXT DEFAULT CURRENT_TIMESTAMP, updatedAt TEXT DEFAULT CURRENT_TIMESTAMP);`);
const events = new EventEmitter();
for (const name of ['user:registered','user:login','note:created','note:updated','note:deleted','chat:message','chat:join','chat:leave']) events.on(name, data => console.log(`[${name}]`, data));
app.disable('x-powered-by');
app.use((req,res,next)=>{res.set('X-Content-Type-Options','nosniff');res.set('X-Frame-Options','DENY');res.set('Referrer-Policy','no-referrer');res.set('Content-Security-Policy',"default-src 'self'; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");if(req.path.startsWith('/api/'))res.set('Cache-Control','no-store');next();});
app.use(express.json({limit:'32kb'}));
// Limit repeated authentication attempts per IP without additional libraries.
const attempts = new Map();
const windowMs = 60_000;
setInterval(()=>{for(const [ip,a] of attempts)if(a.until<=Date.now())attempts.delete(ip);},windowMs).unref();
function authLimit(req,res,next){const now=Date.now();let a=attempts.get(req.ip);if(!a||a.until<=now){a={count:0,until:now+windowMs};attempts.set(req.ip,a);}if(++a.count>15){res.set('Retry-After',String(Math.ceil((a.until-now)/1000)));return res.status(429).json({message:'Too many attempts. Try again in a minute.'});}next();}
app.use(express.static(path.join(__dirname,'public')));
const safeUser = u => ({id:u.id,username:u.username,email:u.email,role:u.role});
const getUser = id => db.prepare('SELECT * FROM users WHERE id=?').get(id);
function verify(token) { const claims=jwt.verify(token,secret,{algorithms:['HS256']}); const user=getUser(Number(claims.sub)); if(!user) throw Error('Unknown user'); return user; }
function auth(req,res,next){ const match=/^Bearer (\S+)$/.exec(req.headers.authorization||''); if(!match) return res.status(403).json({message:'No token provided'}); try{req.user=verify(match[1]);next();}catch{res.status(401).json({message:'Invalid or expired token'});} }
const adminOnly=(req,res,next)=>req.user.role==='admin'?next():res.status(403).json({message:'Admin access required'});
const wrap=fn=>(req,res,next)=>Promise.resolve(fn(req,res,next)).catch(next);
const valid=(v,max)=>typeof v==='string' && v.trim().length>0 && v.length<=max;
app.post('/api/auth/signup',authLimit,wrap(async(req,res)=>{const {username,email,password}=req.body||{}; if(!valid(username,80)||!valid(email,254)||!/^\S+@\S+\.\S+$/.test(email)||typeof password!=='string'||password.length<8||Buffer.byteLength(password)>72) return res.status(400).json({message:'Valid username, email and password (8–72 bytes) required'}); const normalized=email.trim().toLowerCase(); if(db.prepare('SELECT id FROM users WHERE email=?').get(normalized)) return res.status(409).json({message:'Email already registered'}); const hash=await bcrypt.hash(password,12); let result; try{result=db.prepare('INSERT INTO users(username,email,password) VALUES(?,?,?)').run(username.trim(),normalized,hash);}catch(e){if(String(e.message).includes('UNIQUE')) return res.status(409).json({message:'Email already registered'});throw e;} const user=safeUser(getUser(result.lastInsertRowid));events.emit('user:registered',{id:user.id});res.status(201).json({message:'User registered',...user});}));
app.post('/api/auth/login',authLimit,wrap(async(req,res)=>{const {email,password}=req.body||{}; if(typeof email!=='string'||typeof password!=='string'||Buffer.byteLength(password)>72)return res.status(400).json({message:'Email and password required'}); const user=db.prepare('SELECT * FROM users WHERE email=?').get(email.trim().toLowerCase()); if(!user||!await bcrypt.compare(password,user.password))return res.status(401).json({message:'Invalid credentials'});const token=jwt.sign({sub:String(user.id)},secret,{algorithm:'HS256',expiresIn:'1h'});events.emit('user:login',{id:user.id});res.json({message:'Login successful',token,user:safeUser(user)});}));
app.get('/api/profile',auth,(req,res)=>res.json(safeUser(req.user)));
app.get('/api/admin/users',auth,adminOnly,(req,res)=>res.json(db.prepare('SELECT id,username,email,role FROM users').all()));
app.get('/api/notes',auth,(req,res)=>res.json(db.prepare('SELECT * FROM notes WHERE owner=? ORDER BY id DESC').all(req.user.id)));
function note(req){return db.prepare('SELECT * FROM notes WHERE id=? AND owner=?').get(req.params.id,req.user.id);}
app.get('/api/notes/:id',auth,(req,res)=>{const n=note(req);return n?res.json(n):res.status(404).json({message:'Note not found'});});
app.post('/api/notes',auth,(req,res)=>{const {title,content}=req.body||{};if(!valid(title,200)||!valid(content,10000))return res.status(400).json({message:'Title and content required'});const r=db.prepare('INSERT INTO notes(owner,title,content) VALUES(?,?,?)').run(req.user.id,title.trim(),content.trim());events.emit('note:created',{id:Number(r.lastInsertRowid),owner:req.user.id});res.status(201).json(db.prepare('SELECT * FROM notes WHERE id=?').get(r.lastInsertRowid));});
app.put('/api/notes/:id',auth,(req,res)=>{if(!note(req))return res.status(404).json({message:'Note not found'});const {title,content}=req.body||{};if(!valid(title,200)||!valid(content,10000))return res.status(400).json({message:'Title and content required'});db.prepare('UPDATE notes SET title=?,content=?,updatedAt=CURRENT_TIMESTAMP WHERE id=? AND owner=?').run(title.trim(),content.trim(),req.params.id,req.user.id);events.emit('note:updated',{id:req.params.id,owner:req.user.id});res.json(note(req));});
app.delete('/api/notes/:id',auth,(req,res)=>{if(!note(req))return res.status(404).json({message:'Note not found'});db.prepare('DELETE FROM notes WHERE id=? AND owner=?').run(req.params.id,req.user.id);events.emit('note:deleted',{id:req.params.id,owner:req.user.id});res.json({message:'Note deleted'});});
io.use((socket,next)=>{try{socket.user=verify(socket.handshake.auth.token);next();}catch{next(Error('Authentication required'));}});
io.on('connection',socket=>{let room;const token=socket.handshake.auth.token;const expiry=jwt.decode(token).exp*1000;const timer=setTimeout(()=>socket.disconnect(true),Math.max(0,expiry-Date.now()));socket.on('joinRoom',(name,ack)=>{if(typeof name!=='string'||!/^[-\w]{1,40}$/.test(name))return typeof ack==='function'&&ack({error:'Invalid room'});if(room)socket.leave("room:"+room);room=name;socket.join("room:"+room);events.emit('chat:join',{user:socket.user.username,room});if(typeof ack==='function')ack({room});});socket.on('chatMessage',(message,ack)=>{if(!room||!valid(message,1000))return typeof ack==='function'&&ack({error:'Join a room and enter a message'});const data={room,username:socket.user.username,message:message.trim(),time:new Date().toISOString()};io.to("room:"+room).emit('chatMessage',data);events.emit('chat:message',{room,username:socket.user.username});if(typeof ack==='function')ack({ok:true});});socket.on('disconnect',()=>{clearTimeout(timer);events.emit('chat:leave',{user:socket.user.username,room});});});
app.use('/api',(req,res)=>res.status(404).json({message:'API route not found'}));
app.use((err,req,res,next)=>{console.error(err.message);const code=err.status===400?400:err.status===413?413:500;res.status(code).json({message:code===400?'Invalid JSON':code===413?'Request too large':'Server error'});});
if(require.main===module){if(process.argv.includes('--promote-admin')){const email=process.env.ADMIN_EMAIL;if(!email)throw Error('Set ADMIN_EMAIL first');const r=db.prepare("UPDATE users SET role='admin' WHERE email=?").run(email.trim().toLowerCase());console.log(r.changes?'Admin promoted':'User not found');db.close();}else server.listen(process.env.PORT||5000,()=>console.log(`[server] http://localhost:${process.env.PORT||5000}`));}
module.exports={app,server,io,db};
