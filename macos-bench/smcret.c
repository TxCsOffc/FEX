// smcret.exe: code that is rewritten while a call out of it is still running must continue with the new bytes after the return
#include <windows.h>
#include <stdio.h>
#include <string.h>
static unsigned char *mem; static volatile int want; static int depth;
static void patch(void){ *(volatile int*)(mem+13+1)=want; }
typedef int(*F)(void);
static DWORD WINAPI worker(void*p){ patch(); return 0; }
static void back(void){ patch(); }
static void backThread(void){ HANDLE h=CreateThread(0,0,worker,0,0,0); WaitForSingleObject(h,INFINITE); CloseHandle(h); }
static void build(void*cb){ unsigned char c[]={0x48,0x83,0xec,0x28, 0xff,0x15,0x0d,0,0,0, 0x90,0x90,0x90, 0xb8,1,0,0,0, 0x48,0x83,0xc4,0x28, 0xc3};
  memcpy(mem,c,sizeof c); *(void**)(mem+10+0x0d+0)=cb; }
int main(void){ int bad=0; mem=VirtualAlloc(0,65536,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);
  // the pointer sits right after the code: move it out of the way of the ret
  for(int mode=0;mode<2;mode++){ unsigned char c[]={0x48,0x83,0xec,0x28, 0xff,0x15,0xf6,0x0f,0,0, 0x90,0x90,0x90, 0xb8,1,0,0,0, 0x48,0x83,0xc4,0x28, 0xc3};
    memcpy(mem,c,sizeof c); *(void**)(mem+0x1000)=mode?(void*)backThread:(void*)back; FlushInstructionCache(GetCurrentProcess(),mem,4096);
    int n=mode?3000:200000; for(int i=0;i<n;i++){ want=i*7+3; int r=((F)mem)(); if(r!=want&&bad++<5)printf("mode %d step %d: got %d want %d\n",mode,i,r,want); } }
  printf("%s smc.return bad=%d\n",bad?"FAIL":"PASS",bad); return bad!=0; }
