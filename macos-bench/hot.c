// hot.exe <mode> <seconds>: one hot loop for sampling; prints ns per iteration
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static volatile DWORD s;
int main(int c,char**v){int m=atoi(v[1]);double sec=atof(v[2]);LARGE_INTEGER a,b,f;QueryPerformanceFrequency(&f);CRITICAL_SECTION cs;InitializeCriticalSection(&cs);SRWLOCK l=SRWLOCK_INIT;long long n=0;
 HANDLE h=CreateEventA(0,1,1,0);void*p;DWORD t=TlsAlloc();static char x[256],y[256];
 QueryPerformanceCounter(&a);do{for(int i=0;i<100000;i++)switch(m){
  case 0:s=GetCurrentThreadId();break; case 1:EnterCriticalSection(&cs);LeaveCriticalSection(&cs);break;
  case 2:AcquireSRWLockExclusive(&l);ReleaseSRWLockExclusive(&l);break; case 3:s=(DWORD)(size_t)TlsGetValue(t);break;
  case 4:p=HeapAlloc(GetProcessHeap(),0,64);HeapFree(GetProcessHeap(),0,p);break; case 5:memcpy(x,y,200);__asm__ volatile(""::"r"(x):"memory");break;
  case 6:s=WaitForSingleObject(h,0);i+=99;n-=99;break; case 7:{LARGE_INTEGER q;QueryPerformanceCounter(&q);s=q.LowPart;}break;}
  n+=100000;QueryPerformanceCounter(&b);}while((b.QuadPart-a.QuadPart)<sec*f.QuadPart);
 printf("mode %d %.2f ns\n",m,(b.QuadPart-a.QuadPart)*1e9/f.QuadPart/n);return 0;}
