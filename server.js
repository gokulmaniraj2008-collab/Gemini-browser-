import express from "express";
import cors from "cors";
import { chromium } from "playwright";
import { randomUUID, createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { WebSocketServer, WebSocket } from "ws";

const app=express(); app.set("trust proxy",1); app.use(express.json({limit:"2mb"}));
app.use(cors({origin:process.env.CORS_ORIGIN?.split(",")??"*",exposedHeaders:["Mcp-Session-Id","WWW-Authenticate"]}));
const PORT=Number(process.env.PORT||3000);
const SUPABASE_URL=(process.env.SUPABASE_URL||"").replace(/\/$/,"");
const SUPABASE_PUBLISHABLE_KEY=process.env.SUPABASE_PUBLISHABLE_KEY||"";
const AUTH_BASE=SUPABASE_URL?SUPABASE_URL+"/auth/v1":"";
const MCP_RESOURCE=process.env.MCP_RESOURCE_URL||"https://gemini-browser-mcp.onrender.com/mcp";
const JWKS=AUTH_BASE?createRemoteJWKSet(new URL(AUTH_BASE+"/.well-known/jwks.json")):null;
const sessions=new Map(); let browser; const browserContexts=new Map(); const activePages=new Map(); const controlModes=new Map();
const liveCursors=new Map();
const liveStreamTickets=new Map();
async function moveTrackedMouse(userId,page,x,y){const v=page.viewportSize();if(!v)return;const nx=Math.max(0,Math.min(v.width-1,Math.round(x))),ny=Math.max(0,Math.min(v.height-1,Math.round(y)));liveCursors.set(userId,{x:nx,y:ny,viewport:v,updatedAt:Date.now(),click:false});await page.mouse.move(nx,ny,{steps:18});}
async function clickTrackedMouse(userId,page,x,y){await moveTrackedMouse(userId,page,x,y);await page.mouse.click(Math.round(x),Math.round(y));const c=liveCursors.get(userId);if(c)liveCursors.set(userId,{...c,click:true,updatedAt:Date.now()});}
const profileTokens=new Map(), profileLoaded=new Set(), profileSaveTimers=new Map();
const PROFILE_ENCRYPTION_KEY=process.env.BROWSER_STATE_ENCRYPTION_KEY||"";
function profileCryptoKey(){const key=Buffer.from(PROFILE_ENCRYPTION_KEY,"base64");if(key.length!==32)throw new Error("BROWSER_STATE_ENCRYPTION_KEY must be a base64-encoded 32-byte key.");return key;}
function encryptProfile(value){const iv=randomBytes(12),cipher=createCipheriv("aes-256-gcm",profileCryptoKey(),iv);const encrypted=Buffer.concat([cipher.update(JSON.stringify(value),"utf8"),cipher.final()]);return [iv.toString("base64"),cipher.getAuthTag().toString("base64"),encrypted.toString("base64")].join(".");}
function decryptProfile(value){const [iv,tag,data]=String(value).split(".");if(!iv||!tag||!data)throw new Error("Stored browser profile has an invalid format.");const decipher=createDecipheriv("aes-256-gcm",profileCryptoKey(),Buffer.from(iv,"base64"));decipher.setAuthTag(Buffer.from(tag,"base64"));return JSON.parse(Buffer.concat([decipher.update(Buffer.from(data,"base64")),decipher.final()]).toString("utf8"));}
function profileStoreReady(){return Boolean(SUPABASE_URL&&SUPABASE_PUBLISHABLE_KEY&&PROFILE_ENCRYPTION_KEY);}
async function loadProfileState(userId){if(!profileStoreReady())return undefined;const response=await fetch(SUPABASE_URL+"/rest/v1/gemini_browser_profiles?user_id=eq."+encodeURIComponent(userId)+"&select=encrypted_state",{headers:{apikey:SUPABASE_PUBLISHABLE_KEY,Authorization:"Bearer "+(profileTokens.get(userId)||"")}});if(!response.ok)throw new Error("Could not load saved browser profile ("+response.status+").");const rows=await response.json();if(!rows.length)return undefined;return decryptProfile(rows[0].encrypted_state);}
async function saveProfileState(userId,context){if(!profileStoreReady()||!profileTokens.has(userId)||!context||context.browser()?.isConnected()!==true)return;const encrypted_state=encryptProfile(await context.storageState());const response=await fetch(SUPABASE_URL+"/rest/v1/gemini_browser_profiles?on_conflict=user_id",{method:"POST",headers:{apikey:SUPABASE_PUBLISHABLE_KEY,Authorization:"Bearer "+(profileTokens.get(userId)||""),"Content-Type":"application/json",Prefer:"resolution=merge-duplicates,return=minimal"},body:JSON.stringify({user_id:userId,encrypted_state,updated_at:new Date().toISOString()})});if(!response.ok)throw new Error("Could not save browser profile ("+response.status+").");}
function scheduleProfileSave(userId,context){if(!profileStoreReady())return;const previous=profileSaveTimers.get(userId);if(previous)clearTimeout(previous);profileSaveTimers.set(userId,setTimeout(()=>{profileSaveTimers.delete(userId);saveProfileState(userId,context).catch(error=>console.error("Browser profile save failed:",error.message));},1800));}
function watchProfilePages(userId,context){const attach=page=>{page.on("framenavigated",()=>scheduleProfileSave(userId,context));page.on("close",()=>scheduleProfileSave(userId,context));};for(const page of context.pages())attach(page);context.on("page",attach);}
const configured=()=>Boolean(SUPABASE_URL&&SUPABASE_PUBLISHABLE_KEY&&JWKS);
function unauthorized(res){res.set("WWW-Authenticate",'Bearer resource_metadata="https://gemini-browser-mcp.onrender.com/.well-known/oauth-protected-resource/mcp", scope="openid"');return res.status(401).json({error:"invalid_token",error_description:"A valid Supabase OAuth access token is required."});}
async function requireOAuth(req,res,next){
 if(!configured())return res.status(503).json({error:"Set SUPABASE_URL and SUPABASE_PUBLISHABLE_KEY"});
 const token=/^Bearer\s+(.+)$/i.exec(req.headers.authorization||"")?.[1]; if(!token)return unauthorized(res);
 try{const {payload}=await jwtVerify(token,JWKS,{issuer:AUTH_BASE,audience:"authenticated"});if(!payload.sub)return unauthorized(res);req.auth={userId:payload.sub,claims:payload};profileTokens.set(payload.sub,token);next();}catch{return unauthorized(res);}
}
async function withPreview(p,message){
 const pageUrl=p.url();
 const pageTitle=await p.title().catch(()=>"");
 try{
  const b=await p.screenshot({type:"jpeg",quality:55,timeout:5000,animations:"disabled"});
  return{content:[{type:"text",text:JSON.stringify({message,url:pageUrl,title:pageTitle,screenshot:"captured"})},{type:"image",data:b.toString("base64"),mimeType:"image/jpeg"}]};
 }catch(error){
  return{content:[{type:"text",text:JSON.stringify({message,url:pageUrl,title:pageTitle,screenshot:"unavailable",screenshotError:error.message})}]};
 }
}
async function getPage(userId="live"){
 if(!browser||!browser.isConnected()){browser=await chromium.launch({headless:true,args:["--no-sandbox","--disable-setuid-sandbox","--disable-dev-shm-usage"]});}
 let context=browserContexts.get(userId);
 if(!context||context.browser()?.isConnected()!==true){let storageState;if(!profileLoaded.has(userId)){profileLoaded.add(userId);try{storageState=await loadProfileState(userId);}catch(error){profileLoaded.delete(userId);throw error;}}context=await browser.newContext({...(storageState?{storageState}:{}),viewport:{width:1365,height:900},userAgent:"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",locale:"en-US"});browserContexts.set(userId,context);watchProfilePages(userId,context);}
 let page=activePages.get(userId);
 if(!page||page.isClosed())page=context.pages().find(p=>!p.isClosed())||await context.newPage();
 activePages.set(userId,page);
 page.setDefaultTimeout(15000);
 return page;
}
async function getUserContext(userId){await getPage(userId);return browserContexts.get(userId);}
function assertAiControl(userId){if(controlModes.get(userId)==="manual")throw new Error("Manual control is active. Ask the user to return control to ChatGPT before executing browser actions.");}

function cleanYouTubeUrl(rawUrl){
 if(!rawUrl)return rawUrl;
 try{
  const parsed=new URL(rawUrl,"https://www.youtube.com");
  if(parsed.hostname.includes("google.")&&parsed.pathname.includes("/sorry")){
   const target=parsed.searchParams.get("continue");
   if(target)return cleanYouTubeUrl(target);
  }
  const videoId=parsed.searchParams.get("v");
  if(videoId)return "https://www.youtube.com/watch?v="+videoId;
  return parsed.toString();
 }catch{return rawUrl;}
}
function makeServer(userId){
 const s=new McpServer({name:"gemini-browser-mcp",version:"1.1.0"});
 s.tool("browser_navigate","Open a website URL.",{url:z.string().url()},async({url})=>{assertAiControl(userId);const p=await getPage(userId);await p.goto(url,{waitUntil:"domcontentloaded",timeout:45000});return await withPreview(p,JSON.stringify({title:await p.title(),url:p.url()}));});
 s.tool("browser_back","Go back in the active tab.",{},async()=>{assertAiControl(userId);const p=await getPage(userId);await p.goBack({waitUntil:"domcontentloaded"}).catch(()=>{});return await withPreview(p,JSON.stringify({url:p.url(),title:await p.title(),action:"back"}));});
 s.tool("browser_forward","Go forward in the active tab.",{},async()=>{assertAiControl(userId);const p=await getPage(userId);await p.goForward({waitUntil:"domcontentloaded"}).catch(()=>{});return await withPreview(p,JSON.stringify({url:p.url(),title:await p.title(),action:"forward"}));});
 s.tool("browser_reload","Reload the active tab.",{},async()=>{assertAiControl(userId);const p=await getPage(userId);await p.reload({waitUntil:"domcontentloaded"});return await withPreview(p,JSON.stringify({url:p.url(),title:await p.title(),action:"reload"}));});
 s.tool("browser_get_state","Get active tab and all tab metadata.",{},async()=>{const c=await getUserContext(userId);const pages=c.pages().filter(p=>!p.isClosed());const active=await getPage(userId);return{content:[{type:"text",text:JSON.stringify({activeUrl:active.url(),activeTitle:await active.title(),tabs:await Promise.all(pages.map(async(p,index)=>({index,url:p.url(),title:await p.title(),active:p===active})))})}]};});
 s.tool("browser_new_tab","Open a new tab, optionally at a URL.",{url:z.string().url().optional()},async({url})=>{assertAiControl(userId);const c=await getUserContext(userId);const p=await c.newPage();activePages.set(userId,p);p.setDefaultTimeout(15000);if(url)await p.goto(url,{waitUntil:"domcontentloaded",timeout:45000});return await withPreview(p,JSON.stringify({action:"new_tab",url:p.url(),title:await p.title(),tabIndex:c.pages().indexOf(p)}));});
 s.tool("browser_switch_tab","Switch active tab by zero-based tab index.",{index:z.number().int().min(0)},async({index})=>{assertAiControl(userId);const c=await getUserContext(userId);const pages=c.pages().filter(p=>!p.isClosed());if(index>=pages.length)throw new Error("Tab index out of range");const p=pages[index];activePages.set(userId,p);await p.bringToFront();return await withPreview(p,JSON.stringify({action:"switch_tab",index,url:p.url(),title:await p.title()}));});
 s.tool("browser_close_tab","Close a tab by zero-based index; if omitted, close the active tab.",{index:z.number().int().min(0).optional()},async({index})=>{assertAiControl(userId);const c=await getUserContext(userId);const pages=c.pages().filter(p=>!p.isClosed());const active=await getPage(userId);const target=index===undefined?active:pages[index];if(!target)throw new Error("Tab index out of range");if(pages.length===1){await target.goto("about:blank");activePages.set(userId,target);return{content:[{type:"text",text:"Last tab reset to blank; browser context remains open."}]};}await target.close();const remaining=c.pages().filter(p=>!p.isClosed());const p=remaining[Math.max(0,Math.min(index??remaining.length-1,remaining.length-1))]||remaining[0];activePages.set(userId,p);await p.bringToFront();return await withPreview(p,JSON.stringify({action:"close_tab",url:p.url(),title:await p.title(),tabs:remaining.length}));});

 s.tool("browser_click","Click an element by selector.",{selector:z.string().min(1)},async({selector})=>{assertAiControl(userId);const p=await getPage(userId);const target=p.locator(selector).first(),box=await target.boundingBox().catch(()=>null);if(box)await moveTrackedMouse(userId,p,box.x+box.width/2,box.y+box.height/2);await target.click();return await withPreview(p,"Clicked "+selector+"; "+p.url());});
 s.tool("browser_type","Type into an input.",{selector:z.string().min(1),text:z.string(),pressEnter:z.boolean().optional().default(false)},async({selector,text,pressEnter})=>{assertAiControl(userId);const p=await getPage(userId);const l=p.locator(selector).first();await l.fill(text);if(pressEnter)await l.press("Enter");return await withPreview(p,"Typed into "+selector);});
 s.tool("browser_scroll","Scroll the current page.",{deltaX:z.number().default(0),deltaY:z.number().default(700)},async({deltaX,deltaY})=>{assertAiControl(userId);const p=await getPage(userId);await p.evaluate(({x,y})=>window.scrollBy(x,y),{x:deltaX,y:deltaY});return await withPreview(p,"Scrolled "+deltaX+","+deltaY+"; "+p.url());});
 s.tool("browser_extract","Extract visible text and top links.",{selector:z.string().optional(),maxChars:z.number().int().min(500).max(20000).default(8000)},async({selector,maxChars})=>{const p=await getPage(userId);const d=await p.evaluate(({selector,limit})=>{const root=selector?document.querySelector(selector):document.body;return{title:document.title,url:location.href,text:(root?.innerText||"").slice(0,limit),links:Array.from((root||document).querySelectorAll("a[href]")).slice(0,30).map(a=>({text:(a.innerText||"").trim().slice(0,160),href:a.href}))};},{selector,limit:maxChars});return{content:[{type:"text",text:JSON.stringify(d)}]};});
 s.tool("browser_screenshot","Capture a JPEG screenshot as base64.",{fullPage:z.boolean().default(false)},async({fullPage})=>{const p=await getPage(userId);const b=await p.screenshot({fullPage,type:"jpeg",quality:75});return{content:[{type:"image",data:b.toString("base64"),mimeType:"image/jpeg"}]};});
 s.tool("browser_media_control","Control HTML5 media in the active tab and verify playback state.",{action:z.enum(["play","pause","mute","unmute"]),},async({action})=>{assertAiControl(userId);const p=await getPage(userId);const before=await p.locator("video,audio").evaluateAll(nodes=>nodes.map(v=>({time:v.currentTime,paused:v.paused,muted:v.muted,duration:Number.isFinite(v.duration)?v.duration:null}))).catch(()=>[]);if(!before.length)return{content:[{type:"text",text:JSON.stringify({status:"no_media_element",message:"No HTML5 audio or video element was found in the active tab."})}]};await p.locator("video,audio").evaluateAll((nodes,action)=>nodes.forEach(v=>{if(action==="play")v.play().catch(()=>{});if(action==="pause")v.pause();if(action==="mute")v.muted=true;if(action==="unmute")v.muted=false;}),action);await p.waitForTimeout(1200);const after=await p.locator("video,audio").evaluateAll(nodes=>nodes.map(v=>({time:v.currentTime,paused:v.paused,muted:v.muted,duration:Number.isFinite(v.duration)?v.duration:null})));const advanced=after.some((v,i)=>v.time>(before[i]?.time??0)+0.25);const confirmed=action==="play"?advanced:action==="pause"?after.every(v=>v.paused):action==="mute"?after.every(v=>v.muted):after.every(v=>!v.muted);return{content:[{type:"text",text:JSON.stringify({action,confirmed,status:confirmed?"verified":"unconfirmed",before,after,message:action==="play"&&!advanced?"Playback did not advance; autoplay or site policy may have blocked it.":undefined})}]};});

 s.tool("browser_play_youtube","Search YouTube, open the first video, and return its clean title and URL.",{query:z.string().min(1)},async({query})=>{assertAiControl(userId);
  const p=await getPage(userId);
  const searchUrl="https://www.youtube.com/results?search_query="+encodeURIComponent(query);
  await p.goto(searchUrl,{waitUntil:"domcontentloaded",timeout:45000});
  await p.waitForTimeout(4500);
  await p.waitForFunction(()=>document.querySelectorAll('a[href*="/watch?v="]').length>0||/captcha|unusual traffic|not a bot/i.test(document.body?.innerText||""),{timeout:12000}).catch(()=>{});
  for(const label of ["Accept all","Reject all","I agree","Accept"]){
   const b=p.getByRole("button",{name:new RegExp("^"+label+"$","i")}).first();
   if(await b.isVisible().catch(()=>false)){await b.click({timeout:2500}).catch(()=>{});await p.waitForTimeout(1000);break;}
  }
  const selectors=['ytd-video-renderer a#video-title','a#video-title[href*="/watch"]','a[href*="/watch?v="]'];
  let link=null;
  for(const selector of selectors){const candidate=p.locator(selector).first();if(await candidate.isVisible().catch(()=>false)){link=candidate;break;}}
  if(!link){
   const body=(await p.locator("body").innerText().catch(()=>"")).slice(0,1800);
   const blocked=/not a bot|unusual traffic|captcha|robot/i.test(body);
   return{content:[{type:"text",text:JSON.stringify({status:blocked?"youtube_blocked_or_verification":"no_video_result",message:blocked?"YouTube displayed a bot-check or verification page. Open the search URL in a regular browser.":"No supported video link appeared; open the search URL directly.",searchUrl,pageTitle:await p.title(),visibleText:body})}]};
  }
  const title=(await link.getAttribute("title"))||(await link.innerText().catch(()=>""))||"YouTube video";
  const rawHref=await link.getAttribute("href");
  const cleanUrl=cleanYouTubeUrl(rawHref);
  await link.click({timeout:10000}).catch(()=>{});
  await p.waitForURL(/youtube\.com\/watch/,{timeout:12000}).catch(()=>{});
  return{content:[{type:"text",text:JSON.stringify({title,url:cleanUrl||cleanYouTubeUrl(p.url()),searchUrl})}]};
 });

 const LIVE_UI_URI="ui://gemini-browser/live-view-v2.html";
 s.registerResource("browser-live-view",LIVE_UI_URI,{},async()=>({contents:[{uri:LIVE_UI_URI,mimeType:"text/html;profile=mcp-app",text:readFileSync(new URL("./public/browser-live.html",import.meta.url),"utf8"),_meta:{ui:{prefersBorder:true,csp:{connectDomains:["https://gemini-browser-mcp.onrender.com","wss://gemini-browser-mcp.onrender.com"],resourceDomains:[]}},"openai/ui":{availableDisplayModes:["inline","pip","fullscreen"]},"openai/widgetDescription":"Live view of the user's shared Chromium browser. Refreshes screenshots and lets the user take manual control."}}]}));
 const liveSnapshot=async()=>{const p=await getPage(userId),c=await getUserContext(userId),pages=c.pages().filter(x=>!x.isClosed());const ticket=randomUUID();liveStreamTickets.set(ticket,{userId,expires:Date.now()+60000});return{url:p.url(),title:await p.title(),mode:controlModes.get(userId)||"ai",streamUrl:"wss://gemini-browser-mcp.onrender.com/live/stream?ticket="+ticket,cursor:liveCursors.get(userId)||null,screenshot:(await p.screenshot({type:"jpeg",quality:58})).toString("base64"),viewport:p.viewportSize(),tabs:await Promise.all(pages.map(async(page,index)=>({index,url:page.url(),title:await page.title(),active:page===p}))) };};
 s.registerTool("browser_open_live_view",{title:"Open Gemini Browser live view",description:"Open the interactive live browser panel inside ChatGPT. Shows the same Chromium session used by browser automation and lets the user take manual control.",inputSchema:{},annotations:{readOnlyHint:true,destructiveHint:false,openWorldHint:false},_meta:{ui:{resourceUri:LIVE_UI_URI},"openai/outputTemplate":LIVE_UI_URI,"openai/toolInvocation/invoking":"Opening live browser…","openai/toolInvocation/invoked":"Live browser ready"}},async()=>({structuredContent:{ready:true,message:"The interactive live browser panel is ready."},content:[{type:"text",text:"Opened the shared Gemini Browser live view."}]}));
 s.registerTool("browser_live_snapshot",{title:"Get live browser frame",description:"Internal UI tool: returns the current screenshot and browser state for the live viewer.",inputSchema:{},_meta:{ui:{visibility:["app"]}},annotations:{readOnlyHint:true,destructiveHint:false,openWorldHint:false}},async()=>({structuredContent:await liveSnapshot()}));
 s.registerTool("browser_live_action",{title:"Control live browser",description:"Internal UI tool: performs an action from the embedded live browser panel. Enable manual takeover before interacting.",inputSchema:{action:z.enum(["mode","navigate","back","forward","reload","click","type","key","scroll"]),mode:z.enum(["ai","manual"]).optional(),url:z.string().optional(),x:z.number().optional(),y:z.number().optional(),text:z.string().max(5000).optional(),pressEnter:z.boolean().optional(),key:z.enum(["Enter","Tab","Escape","Backspace","ArrowUp","ArrowDown","ArrowLeft","ArrowRight","Home","End","PageUp","PageDown"]).optional(),deltaY:z.number().min(-3000).max(3000).optional()},_meta:{ui:{visibility:["app"]}},annotations:{readOnlyHint:false,destructiveHint:false,openWorldHint:true}},async({action,mode,url,x,y,text,pressEnter,key,deltaY})=>{
  if(action==="mode"){if(!mode)throw new Error("Choose ai or manual mode.");controlModes.set(userId,mode);return{structuredContent:await liveSnapshot()};}
  if(controlModes.get(userId)!=="manual")throw new Error("Select Take control before using browser controls.");
  const p=await getPage(userId);
  if(action==="navigate"){let target;try{target=new URL(url||"");}catch{throw new Error("Enter a valid website URL.");}if(!["http:","https:"].includes(target.protocol))throw new Error("Only HTTP and HTTPS URLs are allowed.");await p.goto(target.toString(),{waitUntil:"domcontentloaded",timeout:45000});}
  else if(action==="back")await p.goBack({waitUntil:"domcontentloaded"}).catch(()=>{});
  else if(action==="forward")await p.goForward({waitUntil:"domcontentloaded"}).catch(()=>{});
  else if(action==="reload")await p.reload({waitUntil:"domcontentloaded"});
  else if(action==="click"){const v=p.viewportSize();if(!v||!Number.isFinite(x)||!Number.isFinite(y)||x<0||y<0||x>=v.width||y>=v.height)throw new Error("Click coordinates are outside the browser viewport.");await clickTrackedMouse(userId,p,x,y);}
  else if(action==="type"){if(typeof text!=="string"||!text.length)throw new Error("Enter text to type.");await p.keyboard.type(text);if(pressEnter)await p.keyboard.press("Enter");}
  else if(action==="key"){if(!key)throw new Error("Choose a supported key.");await p.keyboard.press(key);}
  else if(action==="scroll")await p.mouse.wheel(0,deltaY??600);
  return{structuredContent:await liveSnapshot()};
 });

 return s;
}

const streamWss=new WebSocketServer({noServer:true});
const liveHttpServer=app.listen(PORT,"0.0.0.0",()=>console.log("Gemini Browser MCP OAuth server listening on "+PORT));
liveHttpServer.on("upgrade",(req,socket,head)=>{
 try{const u=new URL(req.url,"http://localhost");if(u.pathname!=="/live/stream"){socket.destroy();return;}const ticket=u.searchParams.get("ticket"),entry=liveStreamTickets.get(ticket);liveStreamTickets.delete(ticket);if(!entry||entry.expires<Date.now()){socket.destroy();return;}streamWss.handleUpgrade(req,socket,head,ws=>streamWss.emit("connection",ws,{userId:entry.userId}));}catch{socket.destroy();}
});
streamWss.on("connection",async(ws,{userId})=>{
 let closed=false,cdp=null;
 const stop=async()=>{closed=true;try{if(cdp){await cdp.send("Page.stopScreencast").catch(()=>{});await cdp.detach().catch(()=>{});}}catch{}};
 ws.on("close",stop);ws.on("error",stop);
 try{const page=await getPage(userId);cdp=await page.context().newCDPSession(page);
 cdp.on("Page.screencastFrame",async event=>{if(closed||ws.readyState!==WebSocket.OPEN)return;try{ws.send(JSON.stringify({type:"frame",data:event.data}));}catch{}finally{await cdp.send("Page.screencastFrameAck",{sessionId:event.sessionId}).catch(()=>{});}});
 await cdp.send("Page.startScreencast",{format:"jpeg",quality:65,maxWidth:1280,maxHeight:900,everyNthFrame:1});
 const timer=setInterval(()=>{if(!closed&&ws.readyState===WebSocket.OPEN)ws.send(JSON.stringify({type:"cursor",cursor:liveCursors.get(userId)||null,viewport:page.viewportSize()}));},60);
 ws.on("close",()=>clearInterval(timer));
 }catch(error){if(ws.readyState===WebSocket.OPEN)ws.send(JSON.stringify({type:"error",message:error.message}));ws.close();}
});
app.get("/live/frame.jpg",requireOAuth,async(req,res)=>{
 try{const p=await getPage(req.auth.userId);const buf=await p.screenshot({type:"jpeg",quality:60});res.set("Content-Type","image/jpeg").set("Cache-Control","no-store").send(buf);}
 catch(err){res.status(503).type("text/plain").send("Browser not ready: "+err.message);}
});
app.post("/live/click",requireOAuth,async(req,res)=>{
 try{
  const {x,y}=req.body??{};
  if(typeof x!=="number"||typeof y!=="number"||!Number.isFinite(x)||!Number.isFinite(y))return res.status(400).json({ok:false,error:"Invalid x/y coordinates"});
  const p=await getPage(req.auth.userId),viewport=p.viewportSize();
  if(!viewport||x<0||y<0||x>=viewport.width||y>=viewport.height)return res.status(400).json({ok:false,error:"Coordinates outside browser viewport",viewport});
  await clickTrackedMouse(req.auth.userId,p,x,y);res.json({ok:true,x:Math.round(x),y:Math.round(y)});
 }catch(err){res.status(500).json({ok:false,error:err.message});}
});

function checkLiveToken(req,res){
 if(!process.env.LIVE_CONTROL_TOKEN){res.status(503).json({ok:false,error:"Set LIVE_CONTROL_TOKEN in Render environment."});return false;}
 if((req.get("x-live-control-token")||"")!==process.env.LIVE_CONTROL_TOKEN){res.status(401).json({ok:false,error:"Unauthorized"});return false;}
 return true;
}
app.post("/live/type",requireOAuth,async(req,res)=>{
 try{const {text,pressEnter=false}=req.body??{};
 if(typeof text!=="string"||!text.length)return res.status(400).json({ok:false,error:"Text is required"});
 if(text.length>5000)return res.status(413).json({ok:false,error:"Text too long"});
 const p=await getPage(req.auth.userId);await p.keyboard.type(text);if(pressEnter)await p.keyboard.press("Enter");
 res.json({ok:true,typed:text,pressEnter});
 }catch(err){res.status(500).json({ok:false,error:err.message});}
});
app.post("/live/key",requireOAuth,async(req,res)=>{
 try{const {key}=req.body??{};
 const allowed=["Enter","Tab","Escape","Backspace","ArrowUp","ArrowDown","ArrowLeft","ArrowRight","Home","End","PageUp","PageDown"];
 if(typeof key!=="string"||!allowed.includes(key))return res.status(400).json({ok:false,error:"Unsupported key"});
 const p=await getPage(req.auth.userId);await p.keyboard.press(key);res.json({ok:true,key});
 }catch(err){res.status(500).json({ok:false,error:err.message});}
});
app.post("/live/scroll",requireOAuth,async(req,res)=>{
 try{const {deltaY=500}=req.body??{};
 if(typeof deltaY!=="number"||!Number.isFinite(deltaY)||Math.abs(deltaY)>3000)return res.status(400).json({ok:false,error:"Invalid deltaY"});
 const p=await getPage(req.auth.userId);await p.mouse.wheel(0,deltaY);res.json({ok:true,deltaY});
 }catch(err){res.status(500).json({ok:false,error:err.message});}
});


app.get("/live/state",requireOAuth,async(req,res)=>{
 try{const c=await getUserContext(req.auth.userId),pages=c.pages().filter(p=>!p.isClosed()),active=await getPage(req.auth.userId);res.set("Cache-Control","no-store").json({ok:true,mode:controlModes.get(req.auth.userId)||"ai",activeUrl:active.url(),activeTitle:await active.title(),tabs:await Promise.all(pages.map(async(p,index)=>({index,url:p.url(),title:await p.title(),active:p===active}))) });}
 catch(err){res.status(503).json({ok:false,error:err.message});}
});
app.post("/live/mode",requireOAuth,async(req,res)=>{
 const {mode}=req.body||{};if(!["ai","manual"].includes(mode))return res.status(400).json({ok:false,error:"Mode must be ai or manual"});
 controlModes.set(req.auth.userId,mode);res.json({ok:true,mode});
});
app.post("/live/navigate",requireOAuth,async(req,res)=>{
 try{const {url}=req.body||{};let target;try{target=new URL(url);}catch{return res.status(400).json({ok:false,error:"Enter a valid URL"});}if(!["http:","https:"].includes(target.protocol))return res.status(400).json({ok:false,error:"Only HTTP and HTTPS URLs are allowed"});const p=await getPage(req.auth.userId);await p.goto(target.toString(),{waitUntil:"domcontentloaded",timeout:45000});res.json({ok:true,url:p.url(),title:await p.title()});}
 catch(err){res.status(500).json({ok:false,error:err.message});}
});
app.post("/live/history/:action",requireOAuth,async(req,res)=>{
 try{const p=await getPage(req.auth.userId);if(req.params.action==="back")await p.goBack({waitUntil:"domcontentloaded"}).catch(()=>{});else if(req.params.action==="forward")await p.goForward({waitUntil:"domcontentloaded"}).catch(()=>{});else if(req.params.action==="reload")await p.reload({waitUntil:"domcontentloaded"});else return res.status(400).json({ok:false,error:"Unsupported action"});res.json({ok:true,url:p.url(),title:await p.title()});}
 catch(err){res.status(500).json({ok:false,error:err.message});}
});
app.post("/live/tabs",requireOAuth,async(req,res)=>{
 try{const {action,index,url}=req.body||{},c=await getUserContext(req.auth.userId);let pages=c.pages().filter(p=>!p.isClosed());if(action==="new"){const p=await c.newPage();activePages.set(req.auth.userId,p);if(url)await p.goto(url,{waitUntil:"domcontentloaded"});}else if(action==="switch"){if(!Number.isInteger(index)||!pages[index])return res.status(400).json({ok:false,error:"Invalid tab index"});activePages.set(req.auth.userId,pages[index]);await pages[index].bringToFront();}else if(action==="close"){if(!Number.isInteger(index)||!pages[index])return res.status(400).json({ok:false,error:"Invalid tab index"});if(pages.length===1)await pages[index].goto("about:blank");else{await pages[index].close();pages=c.pages().filter(p=>!p.isClosed());activePages.set(req.auth.userId,pages[0]);await pages[0].bringToFront();}}else return res.status(400).json({ok:false,error:"Unsupported tab action"});res.json({ok:true});}
 catch(err){res.status(500).json({ok:false,error:err.message});}
});
app.get("/live",(_,res)=>{
 res.type("html").send(`<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Gemini Browser Live</title>
 <style>*{box-sizing:border-box}body{margin:0;background:#111;color:#fff;font:14px system-ui;text-align:center}.controls{display:flex;flex-wrap:wrap;gap:6px;justify-content:center;padding:8px;background:#1b1b1b;border-bottom:1px solid #333;position:sticky;top:0;z-index:10}input{flex:1 1 220px;max-width:360px;padding:8px 10px;border-radius:6px;border:1px solid #444;background:#0f0f0f;color:#fff;font-size:14px}button{padding:8px 11px;border-radius:6px;border:1px solid #444;background:#272727;color:#fff;cursor:pointer}.bar{padding:7px;font-size:12px;color:#aaa}.stage{position:relative;display:inline-block;max-width:100%}img{display:block;max-width:100%;height:auto;border:1px solid #333;cursor:crosshair}.dot{position:absolute;width:14px;height:14px;margin:-7px;border-radius:50%;border:2px solid #4ade80;pointer-events:none;animation:pop .45s ease-out forwards}@keyframes pop{to{transform:scale(2.2);opacity:0}}</style></head><body>
 <div class="controls" id="authPanel"><input id="email" type="email" placeholder="Supabase email"><input id="password" type="password" placeholder="Password"><button id="loginBtn">Sign in</button><button id="logoutBtn" hidden>Sign out</button></div><div class="controls" id="browserControls" hidden><button id="backBtn">←</button><button id="forwardBtn">→</button><button id="reloadBtn">↻</button><input id="address" type="url" placeholder="Enter website URL"><button id="goBtn">Go</button><button id="takeoverBtn">Take manual control</button><span id="modeLabel">AI control</span><input id="textInput" type="text" placeholder="Type into active browser field…"><button id="typeBtn">Type</button><button id="typeEnterBtn">Type + Enter</button><button id="enterBtn">Enter</button><button id="scrollUpBtn">↑ Up</button><button id="scrollDownBtn">↓ Down</button></div>
 <div class="bar" id="status">Sign in to watch and control your shared browser session.</div><div class="controls" id="tabsBar" hidden></div><div class="stage" id="stage"><img id="screen" src="/live/frame.jpg" alt="Browser View"></div>
 <script type="module">
 import {createClient} from "https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2/+esm";
 const supabase=createClient(${JSON.stringify(SUPABASE_URL)},${JSON.stringify(SUPABASE_PUBLISHABLE_KEY)});
 const img=document.getElementById("screen"),stage=document.getElementById("stage"),status=document.getElementById("status"),textInput=document.getElementById("textInput"),address=document.getElementById("address"),tabsBar=document.getElementById("tabsBar");
 let accessToken=null,frameObjectUrl=null,controlMode="ai";
 const browserControls=document.getElementById("browserControls");
 function setSession(session){accessToken=session?.access_token||null;browserControls.hidden=!accessToken;document.getElementById("logoutBtn").hidden=!accessToken;document.getElementById("loginBtn").hidden=!!accessToken;document.getElementById("email").hidden=!!accessToken;document.getElementById("password").hidden=!!accessToken;status.textContent=accessToken?"Authenticated live browser — shared with your MCP session.":"Sign in with your Supabase account to view and control your browser.";if(accessToken){tabsBar.hidden=false;refreshFrame();refreshState();}else{tabsBar.hidden=true;img.removeAttribute("src");}}
 async function refreshFrame(){if(!accessToken)return;try{const r=await fetch("/live/frame.jpg",{headers:{Authorization:"Bearer "+accessToken}});if(!r.ok)throw new Error("Preview request failed ("+r.status+")");const blob=await r.blob();if(frameObjectUrl)URL.revokeObjectURL(frameObjectUrl);frameObjectUrl=URL.createObjectURL(blob);img.src=frameObjectUrl;}catch(e){status.textContent=e.message;}}
 async function refreshState(){if(!accessToken)return;try{const r=await fetch("/live/state",{headers:{Authorization:"Bearer "+accessToken}});const d=await r.json();if(!r.ok)throw new Error(d.error||"State unavailable");controlMode=d.mode;document.getElementById("modeLabel").textContent=controlMode==="manual"?"Manual control":"AI control";document.getElementById("takeoverBtn").textContent=controlMode==="manual"?"Return control to ChatGPT":"Take manual control";if(document.activeElement!==address)address.value=d.activeUrl||"";tabsBar.innerHTML="";for(const t of d.tabs){const b=document.createElement("button");b.textContent=(t.active?"● ":"")+((t.title||t.url||"New tab").slice(0,22));b.onclick=()=>sendAction("/live/tabs",{action:"switch",index:t.index},"Switched tab");tabsBar.appendChild(b);const close=document.createElement("button");close.textContent="×";close.title="Close tab";close.onclick=()=>sendAction("/live/tabs",{action:"close",index:t.index},"Closed tab");tabsBar.appendChild(close);}const add=document.createElement("button");add.textContent="＋ New tab";add.onclick=()=>sendAction("/live/tabs",{action:"new"},"New tab");tabsBar.appendChild(add);}catch(e){status.textContent=e.message;}}setInterval(()=>{refreshFrame();refreshState();},1000);
 document.getElementById("loginBtn").onclick=async()=>{status.textContent="Signing in…";const {data,error}=await supabase.auth.signInWithPassword({email:document.getElementById("email").value,password:document.getElementById("password").value});if(error){status.textContent=error.message;return;}setSession(data.session);};
 document.getElementById("logoutBtn").onclick=async()=>{await supabase.auth.signOut();setSession(null);img.removeAttribute("src");};
 const {data:{session}}=await supabase.auth.getSession();setSession(session);supabase.auth.onAuthStateChange((_event,next)=>setSession(next));
 async function sendAction(path,body,message){try{const r=await fetch(path,{method:"POST",headers:{"Content-Type":"application/json",Authorization:"Bearer "+accessToken},body:JSON.stringify(body)});const d=await r.json();if(!r.ok)throw new Error(d.error||"Action failed");status.textContent=message;setTimeout(()=>{refreshFrame();refreshState();},180);}catch(e){status.textContent=e.message;}}
 img.addEventListener("click",e=>{if(!img.naturalWidth||!img.naturalHeight||!accessToken)return;const rect=img.getBoundingClientRect(),x=(e.clientX-rect.left)*(img.naturalWidth/rect.width),y=(e.clientY-rect.top)*(img.naturalHeight/rect.height);const dot=document.createElement("div");dot.className="dot";dot.style.left=(e.clientX-rect.left)+"px";dot.style.top=(e.clientY-rect.top)+"px";stage.appendChild(dot);setTimeout(()=>dot.remove(),450);sendAction("/live/click",{x,y},"Clicked ("+Math.round(x)+", "+Math.round(y)+")");});
 async function handleType(pressEnter){const value=textInput.value;if(!value)return;await sendAction("/live/type",{text:value,pressEnter},pressEnter?"Typed and pressed Enter":"Typed text");textInput.value="";}
 document.getElementById("goBtn").onclick=()=>{let u=address.value.trim();if(u&&!/^https?:\\/\\//i.test(u))u="https://"+u;sendAction("/live/navigate",{url:u},"Navigated");};address.addEventListener("keydown",e=>{if(e.key==="Enter")document.getElementById("goBtn").click();});document.getElementById("backBtn").onclick=()=>sendAction("/live/history/back",{},"Back");document.getElementById("forwardBtn").onclick=()=>sendAction("/live/history/forward",{},"Forward");document.getElementById("reloadBtn").onclick=()=>sendAction("/live/history/reload",{},"Reloaded");document.getElementById("takeoverBtn").onclick=async()=>{const next=controlMode==="manual"?"ai":"manual";await sendAction("/live/mode",{mode:next},next==="manual"?"Manual control enabled":"ChatGPT control resumed");};document.getElementById("typeBtn").onclick=()=>handleType(false);document.getElementById("typeEnterBtn").onclick=()=>handleType(true);document.getElementById("enterBtn").onclick=()=>sendAction("/live/key",{key:"Enter"},"Pressed Enter");document.getElementById("scrollUpBtn").onclick=()=>sendAction("/live/scroll",{deltaY:-500},"Scrolled up");document.getElementById("scrollDownBtn").onclick=()=>sendAction("/live/scroll",{deltaY:500},"Scrolled down");textInput.addEventListener("keydown",e=>{if(e.key==="Enter")handleType(true);});
 </script></body></html>`);
});

app.get("/health",(_,res)=>res.status(200).type("text/plain").send("ok"));
function metadata(res){if(!configured())return res.status(503).json({error:"OAuth not configured"});return res.json({resource:MCP_RESOURCE,authorization_servers:[AUTH_BASE],bearer_methods_supported:["header"],scopes_supported:["openid","email","profile"]});}
app.get("/.well-known/oauth-protected-resource",(_,res)=>metadata(res));
app.get("/.well-known/oauth-protected-resource/mcp",(_,res)=>metadata(res));
app.get("/oauth/consent",(_,res)=>{
 if(!configured())return res.status(503).send("OAuth not configured");
 res.type("html").send(`<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Gemini Browser authorization</title><style>body{font:16px system-ui;background:#f4f6fa;display:grid;place-items:center;min-height:100vh;margin:0}.card{background:white;padding:28px;border-radius:16px;max-width:440px;width:calc(100% - 48px);box-shadow:0 8px 32px #0001}input,button{box-sizing:border-box;width:100%;padding:12px;margin:8px 0;border:1px solid #ccd2dc;border-radius:8px}button{background:#202a44;color:white;cursor:pointer}.deny{background:#eee;color:#222}</style></head><body><main class="card"><h2>Authorize Gemini Browser MCP</h2><p>Sign in, review the requesting app and approve access.</p><form id="login"><input id="email" type="email" placeholder="Email" required><input id="password" type="password" placeholder="Password" required><button>Sign in</button></form><section id="approval" hidden><p id="details"></p><button id="approve">Approve access</button><button class="deny" id="deny">Deny</button></section><p id="status"></p></main><script type="module">
import {createClient} from "https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2/+esm";
const supabase=createClient(${JSON.stringify(SUPABASE_URL)},${JSON.stringify(SUPABASE_PUBLISHABLE_KEY)});
const id=new URL(location.href).searchParams.get("authorization_id"),status=document.querySelector("#status"),login=document.querySelector("#login"),approval=document.querySelector("#approval");
if(!id)status.textContent="Missing authorization_id.";
async function details(){const {data,error}=await supabase.auth.oauth.getAuthorizationDetails(id);if(error||!data){status.textContent=error?.message||"Invalid authorization request. Start a fresh connection from Gemini.";login.hidden=true;approval.hidden=true;return;}if(!("authorization_id" in data)&&data.redirect_url){status.textContent="Authorization already completed. Returning to Gemini…";location.replace(data.redirect_url);return;}document.querySelector("#details").textContent="Application: "+(data.client?.name||data.client_name||"Connected application")+" · Scopes: "+(data.scope||"not specified");login.hidden=true;approval.hidden=false;}
login.addEventListener("submit",async e=>{e.preventDefault();status.textContent="Signing in…";const {error}=await supabase.auth.signInWithPassword({email:document.querySelector("#email").value,password:document.querySelector("#password").value});if(error){status.textContent=error.message;return;}await details();});
document.querySelector("#approve").addEventListener("click",async()=>{const button=document.querySelector("#approve");if(button.disabled)return;button.disabled=true;status.textContent="Approving access…";const {data,error}=await supabase.auth.oauth.approveAuthorization(id);if(error){status.textContent=error.message+" Start a fresh connection from Gemini if this request has expired.";button.disabled=false;return;}if(data?.redirect_url){location.replace(data.redirect_url);return;}status.textContent="Approval response was incomplete. Start a fresh connection from Gemini.";button.disabled=false;});
document.querySelector("#deny").addEventListener("click",async()=>{const button=document.querySelector("#deny");if(button.disabled)return;button.disabled=true;status.textContent="Denying access…";const {data,error}=await supabase.auth.oauth.denyAuthorization(id);if(error){status.textContent=error.message;button.disabled=false;return;}if(data?.redirect_url){location.replace(data.redirect_url);return;}status.textContent="Denial response was incomplete.";button.disabled=false;});
const {data:{session}}=await supabase.auth.getSession();if(session&&id)await details();
</script></body></html>`);
});
app.post("/mcp",requireOAuth,async(req,res)=>{const id=req.headers["mcp-session-id"];let transport,server;if(id&&sessions.has(id))({transport,server}=sessions.get(id));else if(!id&&isInitializeRequest(req.body)){server=makeServer(req.auth.userId);transport=new StreamableHTTPServerTransport({sessionIdGenerator:()=>randomUUID(),onsessioninitialized:id=>sessions.set(id,{transport,server})});transport.onclose=()=>{const id=transport.sessionId;if(id)sessions.delete(id);};await server.connect(transport);}else return res.status(400).json({error:"Missing or invalid MCP session"});await transport.handleRequest(req,res,req.body);});
for(const method of ["get","delete"])app[method]("/mcp",requireOAuth,async(req,res)=>{const s=sessions.get(req.headers["mcp-session-id"]);if(!s)return res.status(400).send("Unknown MCP session");await s.transport.handleRequest(req,res);});
app.listen(PORT,"0.0.0.0",()=>console.log("Gemini Browser MCP OAuth server listening on "+PORT));
process.on("SIGTERM",async()=>{try{for(const [userId,context] of browserContexts)await saveProfileState(userId,context).catch(error=>console.error("Final browser profile save failed:",error.message));for(const c of browserContexts.values())await c.close();browserContexts.clear();await browser?.close();}catch{}process.exit(0);});
