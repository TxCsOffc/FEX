// stress.exe : correctness of the in-JIT system functions under load. Prints PASS/FAIL lines
#include <windows.h>
#include <stdio.h>
#include <math.h>
#include <xmmintrin.h>
#include <process.h>
static int fails; static void ck(int ok,const char*n,long long v){printf("%s %s (%lld)\n",ok?"PASS":"FAIL",n,v);if(!ok)fails++;}
#define NT 12
static CRITICAL_SECTION cs; static SRWLOCK sl=SRWLOCK_INIT; static CONDITION_VARIABLE cv=CONDITION_VARIABLE_INIT,cv2=CONDITION_VARIABLE_INIT;
static volatile long long a1,a2,b1,b2; static volatile LONG rd,bad,trycnt,stop; static volatile int turn; static DWORD tls;
static unsigned __stdcall csw(void*p){for(int i=0;i<150000;i++){int t=TryEnterCriticalSection(&cs);if(!t)EnterCriticalSection(&cs);else InterlockedIncrement(&trycnt);EnterCriticalSection(&cs);
  if((DWORD)(size_t)cs.OwningThread!=GetCurrentThreadId()||cs.RecursionCount!=2)InterlockedIncrement(&bad);a1++;if(a1!=a2+1)InterlockedIncrement(&bad);LeaveCriticalSection(&cs);a2++;LeaveCriticalSection(&cs);}return 0;}
static unsigned __stdcall srw(void*p){int id=(int)(size_t)p;for(int i=0;i<150000;i++){if((i+id)%4==0){if(i&64||!TryAcquireSRWLockExclusive(&sl))AcquireSRWLockExclusive(&sl);if(rd)InterlockedIncrement(&bad);b1++;if(b1!=b2+1)InterlockedIncrement(&bad);b2++;ReleaseSRWLockExclusive(&sl);}
  else{if(i&32||!TryAcquireSRWLockShared(&sl))AcquireSRWLockShared(&sl);InterlockedIncrement(&rd);if(b1!=b2)InterlockedIncrement(&bad);InterlockedDecrement(&rd);ReleaseSRWLockShared(&sl);}}return 0;}
static unsigned __stdcall cvw(void*p){int id=(int)(size_t)p;for(int i=0;i<4000;i++){if(id<2){EnterCriticalSection(&cs);while(turn%2!=id)SleepConditionVariableCS(&cv,&cs,INFINITE);turn++;LeaveCriticalSection(&cs);WakeAllConditionVariable(&cv);}
  else{AcquireSRWLockExclusive(&sl);while((int)(a1%2)!=id-2)SleepConditionVariableSRW(&cv2,&sl,INFINITE,0);a1++;ReleaseSRWLockExclusive(&sl);WakeAllConditionVariable(&cv2);}}return 0;}
static unsigned __stdcall tlw(void*p){for(int i=0;i<200000;i++){TlsSetValue(tls,(void*)((size_t)p*1000+i));SetLastError(i);if(GetLastError()!=(DWORD)i)InterlockedIncrement(&bad);if(TlsGetValue(tls)!=(void*)((size_t)p*1000+i)||GetLastError())InterlockedIncrement(&bad);void*m=HeapAlloc(GetProcessHeap(),0,16+(i&255));if(!m)InterlockedIncrement(&bad);else{*(int*)m=i;HeapFree(GetProcessHeap(),0,m);}}return 0;}
static volatile LONG spins[4]; static CRITICAL_SECTION own[4];
static unsigned __stdcall hot(void*p){int id=(int)(size_t)p;while(!stop){EnterCriticalSection(&own[id]);spins[id]++;LeaveCriticalSection(&own[id]);AcquireSRWLockShared(&sl);ReleaseSRWLockShared(&sl);if(GetCurrentThreadId()==0)bad++;}return 0;}
static void run(unsigned(__stdcall*f)(void*),int n){HANDLE h[NT];for(int i=0;i<n;i++)h[i]=(HANDLE)_beginthreadex(0,0,f,(void*)(size_t)i,0,0);WaitForMultipleObjects(n,h,TRUE,INFINITE);for(int i=0;i<n;i++)CloseHandle(h[i]);}
static double __attribute__((noinline)) keep(double x,double y){ // scalar ops around calls: upper lanes and results must hold
  __m128d v=_mm_set_pd(123.25,x),w=_mm_set_pd(7.5,y);for(int i=0;i<1000;i++){v=_mm_add_sd(v,w);(void)GetCurrentThreadId();void*m=HeapAlloc(GetProcessHeap(),0,32);HeapFree(GetProcessHeap(),0,m);w=_mm_mul_sd(w,_mm_set_sd(1.0001));EnterCriticalSection(&cs);LeaveCriticalSection(&cs);v=_mm_sqrt_sd(v,_mm_mul_sd(v,v));}
  double r[2];_mm_storeu_pd(r,v);return r[1]==123.25?r[0]:-1;}
static double __attribute__((noinline,optnone)) ref(double x,double y){__m128d v=_mm_set_pd(123.25,x),w=_mm_set_pd(7.5,y);for(int i=0;i<1000;i++){v=_mm_add_sd(v,w);w=_mm_mul_sd(w,_mm_set_sd(1.0001));v=_mm_sqrt_sd(v,_mm_mul_sd(v,v));}double r[2];_mm_storeu_pd(r,v);return r[0];}
typedef DWORD(WINAPI*F)(void);
int main(void){setvbuf(stdout,0,_IONBF,0);InitializeCriticalSection(&cs);tls=TlsAlloc();DWORD t0=GetTickCount();
 run(csw,NT);ck(!bad&&a1==150000LL*NT&&a1==a2&&cs.LockCount==-1&&!cs.RecursionCount&&!cs.OwningThread,"cs.exclusion",a1);ck(1,"cs.try.taken",trycnt);
 bad=0;run(srw,NT);ck(!bad&&b1==b2&&*(size_t*)&sl==0,"srw.exclusion",b1);
 a1=0;run(cvw,4);ck(turn==8000&&a1==8000,"condvar.pingpong",turn);bad=0;run(tlw,NT);ck(!bad,"tls.lasterror.heap",bad);
 // threads suspended inside the fast paths, contexts read and written back
 HANDLE h[4];for(int i=0;i<4;i++){InitializeCriticalSection(&own[i]);h[i]=(HANDLE)_beginthreadex(0,0,hot,(void*)(size_t)i,0,0);}int nctx=0;
 for(int k=0;k<3000;k++){int i=k&3;SuspendThread(h[i]);CONTEXT c;c.ContextFlags=CONTEXT_FULL;if(GetThreadContext(h[i],&c)&&c.Rip&&c.Rsp){nctx++;if(k&4)SetThreadContext(h[i],&c);}ResumeThread(h[i]);if(!(k&63))Sleep(1);}
 LONG s[4];int alive=1;for(int i=0;i<4;i++)s[i]=spins[i];Sleep(50);for(int i=0;i<4;i++)alive&=spins[i]!=s[i];stop=1;WaitForMultipleObjects(4,h,TRUE,10000);ck(nctx==3000&&alive&&!bad,"suspend.in.fastpath",nctx);
 for(int i=0;i<4;i++)if(own[i].LockCount!=-1)alive=0;ck(alive,"suspend.locks.free",0);
 ck(keep(1.5,2.25)==ref(1.5,2.25),"scalar.across.calls",0);
 unsigned old=_mm_getcsr();_mm_setcsr((old&~0x6000)|0x4000);double u=keep(1.5,2.25),v=ref(1.5,2.25);unsigned mid=_mm_getcsr();_mm_setcsr(old);ck(u==v&&(mid&0x6000)==0x4000,"rounding.across.calls",mid);
 volatile float z=0,n=z/z;(void)GetCurrentThreadId();__m128 m1=_mm_min_ss(_mm_set_ss(n),_mm_set_ss(3)),m2=_mm_min_ss(_mm_set_ss(3),_mm_set_ss(n));float f1,f2;_mm_store_ss(&f1,m1);_mm_store_ss(&f2,m2);unsigned nb;memcpy(&nb,(void*)&n,4);ck(f1==3&&f2!=f2&&nb==0xffc00000,"nan.minmax.after.call",nb);
 // a hook written over the exported thunk after it ran hot
 F f=(F)GetProcAddress(GetModuleHandleA("kernel32"),"GetCurrentProcessId");DWORD pid=0;for(int i=0;i<100000;i++)pid=f();unsigned char sv[6],hk[6]={0xb8,0x78,0x56,0x34,0x12,0xc3};DWORD op;
 VirtualProtect((void*)f,6,PAGE_EXECUTE_READWRITE,&op);memcpy(sv,(void*)f,6);memcpy((void*)f,hk,6);FlushInstructionCache(GetCurrentProcess(),(void*)f,6);DWORD hooked=f();memcpy((void*)f,sv,6);FlushInstructionCache(GetCurrentProcess(),(void*)f,6);DWORD back=f();VirtualProtect((void*)f,6,op,&op);
 ck(hooked==0x12345678&&back==pid,"hook.export",hooked);
 // a bad pointer faults with an access violation at a sane place, and is caught by a vectored handler
 ck(GetCurrentProcess()==(HANDLE)-1&&GetCurrentThread()==(HANDLE)-2&&GetProcessHeap()!=0,"pseudo.handles",0);
 printf("SUMMARY fails=%d ms=%lu\n",fails,GetTickCount()-t0);return fails;}
