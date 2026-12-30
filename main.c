/* MemEdit: web UI + scanner/freezer on the PS5, using ps5debug-NG on 127.0.0.1:744 */
#include <arpa/inet.h>
#include <math.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "ui.h"
#ifndef SNAP
#define SNAP "/data/memedit.snap"
#endif
#define CHUNK (1<<20)
#define MAXC 2000000
#define MAXR 8192
typedef struct { uint64_t a, v; } Cand;
typedef struct { uint64_t a, e; char n[33]; } Reg;
static Cand *C; static size_t nc;
static Reg R[MAXR]; static int nr, ri, pid, mode, op, sz=4;
static char pname[33], ty='4', msg[64]="ready";
static uint64_t off, target, done, total;
static FILE *snap;
static struct { uint64_t a, v; int n; } F[64]; static int nf;
static uint8_t cur[CHUNK], old[CHUNK];
static int dbg=-1;

#ifdef __PROSPERO__
typedef struct { char pad[45]; char text[3075]; } Note;
int sceKernelSendNotificationRequest(int, Note*, size_t, int);
static void notify(const char *s){ Note n={0}; snprintf(n.text,sizeof n.text,"%s",s); sceKernelSendNotificationRequest(0,&n,sizeof n,0); }
#else
static void notify(const char *s){ puts(s); }
#endif

static void timeout(int s){ struct timeval t={5,0}; setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof t); setsockopt(s,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof t); }
static int io(int s,void *p,size_t n,int wr){ char *b=p; while(n){ ssize_t r=wr?send(s,b,n,0):recv(s,b,n,0); if(r<=0) return 0; b+=r; n-=r; } return 1; }
static void drop(void){ if(dbg>=0) close(dbg); dbg=-1; }
static int status(void){ uint32_t s; return io(dbg,&s,4,0) && s==0x80000000u; }
static int cmd(uint32_t c,const void *body,uint32_t n){
  if(dbg<0){ struct sockaddr_in a={0}; a.sin_family=AF_INET; a.sin_port=htons(744); a.sin_addr.s_addr=htonl(0x7f000001);
    dbg=socket(AF_INET,SOCK_STREAM,0); timeout(dbg);
    if(connect(dbg,(void*)&a,sizeof a)){ drop(); return 0; } }
  uint32_t h[3]={0xFFAABBCC,c,n};
  if(io(dbg,h,12,1) && (!n||io(dbg,(void*)body,n,1)) && status()) return 1;
  drop(); return 0;
}
static void rw_body(uint8_t b[16],uint64_t a,uint32_t n){ memcpy(b,&pid,4); memcpy(b+4,&a,8); memcpy(b+12,&n,4); }
static int mread(uint64_t a,void *p,uint32_t n){ uint8_t b[16]; rw_body(b,a,n); if(!cmd(0xBDAA0002,b,16)) return 0; if(io(dbg,p,n,0)) return 1; drop(); return 0; }
/* writes only inside mapped read+write regions, never into code */
static int mwrite(uint64_t a,const void *p,uint32_t n){ uint8_t b[16]; int i;
  for(i=0;i<nr;i++) if(a>=R[i].a && a+n<=R[i].e) break;
  if(i==nr) return 0;
  rw_body(b,a,n); if(!cmd(0xBDAA0003,b,16)) return 0;
  if(io(dbg,(void*)p,n,1) && status()) return 1; drop(); return 0; }

static void reset(void){ nc=0; mode=0; nf=0; if(snap) fclose(snap); snap=NULL; remove(SNAP); }
static int maps(void){ uint32_t n; uint8_t e[58]; nr=0; total=0;
  if(!cmd(0xBDAA0004,&pid,4)) return 0;
  if(!io(dbg,&n,4,0)) goto bad;
  while(n--){ if(!io(dbg,e,58,0)) goto bad; uint64_t s,t; uint16_t pr; memcpy(&s,e+32,8); memcpy(&t,e+40,8); memcpy(&pr,e+56,2);
    if((pr&3)==3 && t>s && nr<MAXR){ R[nr].a=s; R[nr].e=t; memcpy(R[nr].n,e,32); total+=t-s; nr++; } }
  return nr>0;
  bad: drop(); nr=0; return 0; }
/* returns 1 if pid still has the expected name */
static int alive(void){ uint32_t n; char e[36]; int p,ok=0;
  if(!cmd(0xBDAA0001,0,0) || !io(dbg,&n,4,0)) return 0;
  while(n--){ if(!io(dbg,e,36,0)){ drop(); return 0; } memcpy(&p,e+32,4); if(p==pid){ if(!pname[0]) snprintf(pname,sizeof pname,"%.32s",e); if(!strncmp(e,pname,32)) ok=1; } }
  return ok; }

static double num(uint64_t v){ float f; double d;
  switch(ty){ case '1': return (int8_t)v; case '2': return (int16_t)v; case '4': return (int32_t)v; case '8': return (double)(int64_t)v;
    case 'f': memcpy(&f,&v,4); return f; default: memcpy(&d,&v,8); return d; } }
static uint64_t parse(const char *s){ uint64_t v=0; float f; double d;
  if(ty=='f'){ f=strtof(s,0); memcpy(&v,&f,4); } else if(ty=='d'){ d=strtod(s,0); memcpy(&v,&d,8); }
  else v=(uint64_t)strtoll(s,0,strncmp(s,"0x",2)?10:16);
  if(sz<8) v&=(1ULL<<(sz*8))-1; return v; }
static int match(uint64_t now,uint64_t was){
  int flt=ty=='f'||ty=='d'; double a=num(now), b=num(op==0?target:was);
  if(flt && !isfinite(a)) return 0;
  int eq=flt? fabs(a-b)<=1e-4*fmax(1,fabs(b)) : (op==0? now==target : now==was);
  switch(op){ case 0: return eq; case 1: return flt? a>b : (ty=='8'? (int64_t)now>(int64_t)was : a>b);
    case 2: return flt? a<b : (ty=='8'? (int64_t)now<(int64_t)was : a<b); case 3: return now!=was; default: return now==was; } }
static void finish(const char *m){ mode=0; snprintf(msg,sizeof msg,"%s",m); }

/* one slice of work, so the UI stays responsive. mode: 1 exact, 2 snapshot, 3 compare snapshot, 4 narrow list */
static size_t rd, wr;
static void step(void){
  if(mode==4){
    if(rd>=nc){ nc=wr; finish("done"); return; }
    uint64_t base=C[rd].a; size_t j=rd; while(j<nc && C[j].a+sz<=base+65536) j++;
    uint32_t len=C[j-1].a+sz-base;
    if(mread(base,cur,len)) for(size_t k=rd;k<j;k++){ uint64_t v=0; memcpy(&v,cur+(C[k].a-base),sz); if(match(v,C[k].v)){ C[wr].a=C[k].a; C[wr++].v=v; } }
    rd=j; done=rd; return; }
  if(ri>=nr){
    if(mode==2){ fflush(snap); finish("snapshot ready: change the value, then Next"); }
    else { if(snap){ fclose(snap); snap=NULL; remove(SNAP); } finish("done"); }
    return; }
  uint64_t a=R[ri].a+off, left=R[ri].e-a; uint32_t n=left>CHUNK?CHUNK:left;
  int ok=mread(a,cur,n);
  if(mode==2){ if(!ok) memset(cur,0,n); if(fwrite(cur,1,n,snap)!=n){ reset(); finish("error: disk full"); return; } }
  else {
    if(mode==3 && fread(old,1,n,snap)!=n){ reset(); finish("error: snapshot read"); return; }
    if(ok) for(uint32_t i=0;i+sz<=n;i+=sz){ uint64_t v=0,w=0; memcpy(&v,cur+i,sz); if(mode==3) memcpy(&w,old+i,sz);
      if(!match(v,w)) continue;
      if(nc==MAXC){ nc=0; if(mode==3){ rewind(snap); finish("too many: try another filter"); } else finish("too many: use Unknown"); return; }
      C[nc].a=a+i; C[nc++].v=v; } }
  off+=n; done+=n; if(off>=R[ri].e-R[ri].a){ ri++; off=0; } }

static char out[1<<18]; static int ol;
static void P(const char *f,...){ va_list v; va_start(v,f); if(ol<(int)sizeof out-200) ol+=vsnprintf(out+ol,sizeof out-ol,f,v); va_end(v); }
static void clean(char *s){ for(;*s;s++) if(*s=='"'||*s=='\\'||(unsigned char)*s<32||(*s&128)) *s='_'; }
static const char *q(const char *url,const char *k){ static char b[4][600]; static int i; char *d=b[i=(i+1)&3]; d[0]=0;
  const char *p=strchr(url,'?'); size_t l=strlen(k);
  while(p){ p++; if(!strncmp(p,k,l)&&p[l]=='='){ p+=l+1; size_t n=strcspn(p,"& "); if(n>599) n=599; memcpy(d,p,n); d[n]=0; break; } p=strchr(p,'&'); }
  return d; }

static void api(const char *u){
  const char *c=q(u,"c"); uint64_t a=strtoull(q(u,"a"),0,16);
  if(!strcmp(c,"procs")){ uint32_t n; char e[37]={0}; int p, first=1;
    if(!cmd(0xBDAA0001,0,0)||!io(dbg,&n,4,0)){ P("{\"err\":\"ps5debug-NG not reachable on port 744\"}"); return; }
    P("["); while(n--){ if(!io(dbg,e,36,0)){ drop(); break; } memcpy(&p,e+32,4); e[32]=0; clean(e); P("%s[%d,\"%s\"]",first?"":",",p,e); first=0; } P("]"); return; }
  if(!strcmp(c,"attach")){ reset(); pid=atoi(q(u,"pid")); pname[0]=0; finish(alive()&&maps()?"attached":"error: attach failed"); }
  else if(!strcmp(c,"detach")){ reset(); pid=0; nr=0; finish("detached"); }
  else if(!strcmp(c,"cancel")){ reset(); finish("cancelled"); }
  else if(!strcmp(c,"scan") && pid && !mode){
    const char *o=q(u,"op"), *t=q(u,"t"), *v=q(u,"v"); int first=atoi(q(u,"first"));
    op=!strcmp(o,"eq")?0:!strcmp(o,"inc")?1:!strcmp(o,"dec")?2:!strcmp(o,"chg")?3:4;
    if(first){ reset(); ty=strchr("1248fd",t[0])&&t[0]?t[0]:'4'; sz=ty=='f'?4:ty=='d'?8:ty-'0'; }
    target=parse(v); done=0; ri=0; off=0; rd=wr=0; strcpy(msg,"scanning");
    if(first){ if(!maps()) finish("error: maps");
      else if(!strcmp(o,"unk")){ snap=fopen(SNAP,"w+b"); if(snap) mode=2; else finish("error: cannot create snapshot"); }
      else if(op==0) mode=1; else finish("first scan: Exact or Unknown"); }
    else if(snap){ rewind(snap); mode=3; }
    else if(nc){ mode=4; total=nc; }
    else finish("nothing to narrow"); }
  else if(!strcmp(c,"write")||!strcmp(c,"freeze")){
    uint64_t v=parse(q(u,"v")); int i;
    if(!mwrite(a,&v,sz)) strcpy(msg,"error: write refused or failed");
    else { strcpy(msg,"written");
      if(c[0]=='f'){ for(i=0;i<nf&&F[i].a!=a;i++); if(i<64){ F[i].a=a; F[i].v=v; F[i].n=sz; if(i==nf) nf++; strcpy(msg,"frozen"); } } } }
  else if(!strcmp(c,"unfreeze")){ for(int i=0;i<nf;i++) if(F[i].a==a){ F[i]=F[--nf]; break; } }
  else if(!strcmp(c,"hex")){ uint8_t b[256]; P("{\"hex\":\""); if(mread(a,b,256)) for(int i=0;i<256;i++) P("%02x",b[i]); P("\"}"); return; }
  else if(!strcmp(c,"poke")){ const char *h=q(u,"v"); uint8_t b[256]; int n=0; unsigned x;
    while(n<256 && sscanf(h+2*n,"%2x",&x)==1) b[n++]=x;
    strcpy(msg,n&&mwrite(a,b,n)?"written":"error: write refused or failed"); }
  P("{\"msg\":\"%s\",\"pid\":%d,\"busy\":%d,\"pct\":%d,\"count\":%zu,\"type\":\"%c\",\"rows\":[",msg,pid,mode,
    mode&&total?(int)(done*100/total):100, mode==4?wr:nc, ty);
  if(!mode) for(size_t i=0;i<nc&&i<100;i++){ uint64_t v=0; mread(C[i].a,&v,sz); P("%s[\"%llx\",\"%.10g\"]",i?",":"",(unsigned long long)C[i].a,num(v)); }
  P("],\"frozen\":["); for(int i=0;i<nf;i++) P("%s\"%llx\"",i?",":"",(unsigned long long)F[i].a); P("]}"); }

static void send_res(int s,const char *type,const void *b,size_t n){ char h[200];
  int l=snprintf(h,sizeof h,"HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %zu\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",type,n);
  if(io(s,h,l,1)) io(s,(void*)b,n,1); }
static void serve(int s){ char r[4096]; int n=0; timeout(s);
  while(n<(int)sizeof r-1){ int k=recv(s,r+n,sizeof r-1-n,0); if(k<=0) return; n+=k; r[n]=0; if(strstr(r,"\r\n\r\n")) break; }
  if(!strncmp(r,"GET / ",6)) send_res(s,"text/html; charset=utf-8",ui_html,ui_html_len);
  /* custom header blocks cross-site requests from other web pages */
  else if(!strncmp(r,"GET /api?",9) && strstr(r,"X-Memedit:")){ ol=0; char *e=strchr(r+4,' '); if(e)*e=0; api(r+4); send_res(s,"application/json",out,ol); } }

int main(void){
  signal(SIGPIPE,SIG_IGN); C=malloc(MAXC*sizeof *C); if(!C){ notify("MemEdit: out of memory"); return 1; }
  int l=socket(AF_INET,SOCK_STREAM,0), y=1; setsockopt(l,SOL_SOCKET,SO_REUSEADDR,&y,sizeof y);
  struct sockaddr_in a={0}; a.sin_family=AF_INET; a.sin_port=htons(8844);
  if(bind(l,(void*)&a,sizeof a)||listen(l,8)){ notify("MemEdit: port 8844 is busy (already running?)"); return 1; }
  notify("MemEdit ready: http://<PS5-IP>:8844");
  time_t checked=0;
  for(;;){
    fd_set f; FD_ZERO(&f); FD_SET(l,&f); struct timeval t={0,mode?0:100000};
    if(select(l+1,&f,0,0,&t)>0){ int s=accept(l,0,0); if(s>=0){ serve(s); close(s); } }
    if(pid && (mode||nf) && time(0)-checked>=2){ checked=time(0); if(!alive()){ reset(); pid=0; nr=0; finish("game closed: detached"); } }
    if(mode) step();
    static struct timespec last; struct timespec now; clock_gettime(CLOCK_MONOTONIC,&now);
    if((now.tv_sec-last.tv_sec)*1000+(now.tv_nsec-last.tv_nsec)/1000000>=200){ last=now;
      for(int i=0;i<nf;i++) if(!mwrite(F[i].a,&F[i].v,F[i].n)){ nf=0; strcpy(msg,"freeze stopped: write failed"); } } } }
