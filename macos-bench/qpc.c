// qpc.exe: QueryPerformanceCounter against the system call, in order within and between threads
#include <windows.h>
#include <stdio.h>
typedef LONG(WINAPI*NQ)(LARGE_INTEGER*,LARGE_INTEGER*);static NQ nq;static volatile LONG64 last;static volatile LONG bad,back;
static DWORD WINAPI w(void*p){for(int i=0;i<400000;i++){LONG64 seen=last;LARGE_INTEGER q;QueryPerformanceCounter(&q);if(q.QuadPart<seen)InterlockedIncrement(&back);LONG64 c=last;while(c<q.QuadPart&&(seen=InterlockedCompareExchange64(&last,q.QuadPart,c))!=c)c=seen;}return 0;}
int main(void){nq=(NQ)GetProcAddress(GetModuleHandleA("ntdll"),"NtQueryPerformanceCounter");LARGE_INTEGER a,b,c,f;
 for(int i=0;i<300000;i++){nq(&a,0);if(!QueryPerformanceCounter(&b))bad++;nq(&c,0);if(b.QuadPart<a.QuadPart||b.QuadPart>c.QuadPart)bad++;}
 HANDLE h[6];for(int i=0;i<6;i++)h[i]=CreateThread(0,0,w,0,0,0);WaitForMultipleObjects(6,h,1,INFINITE);
 QueryPerformanceFrequency(&f);QueryPerformanceCounter(&a);Sleep(200);QueryPerformanceCounter(&b);printf("%s qpc bad=%ld back=%ld freq=%lld sleep200=%.1f ms\n",bad||back?"FAIL":"PASS",bad,back,f.QuadPart,(b.QuadPart-a.QuadPart)*1e3/f.QuadPart);return 0;}
