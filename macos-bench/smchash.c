// smchash.exe: one thread rewrites functions, another calls them through pointers right after (more targets than the
// first-level cache holds); every call must run the new code
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <intrin.h>
#define N 3000
static unsigned char*m;static volatile LONG turn;static volatile int ver[N];static volatile LONG stop;
static DWORD WINAPI writer(void*p){unsigned r=1;for(int k=1;!stop;k++){while(turn!=1&&!stop)YieldProcessor();if(stop)break;for(int j=0;j<3;j++){r=r*1103515245+12345;int i=(r>>8)%N;ver[i]=k*4+j;*(volatile int*)(m+i*64+4)=k*4+j;}MemoryBarrier();turn=0;}return 0;}
int main(void){m=VirtualAlloc(0,N*64,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);
 for(int i=0;i<N;i++){unsigned char c[]={0x90,0x90,0x90,0xb8,0,0,0,0,0xc3};memcpy(m+i*64,c,9);}
 HANDLE h=CreateThread(0,0,writer,0,0,0);int bad=0,id[4];DWORD t=GetTickCount();int rounds=0;
 while(GetTickCount()-t<4000){turn=1;while(turn)YieldProcessor();__cpuid(id,0);for(int i=0;i<N;i++){int v=((int(*)(void))(m+i*64))();if(v!=ver[i]&&bad++<4)printf("round %d fn %d got %d want %d\n",rounds,i,v,ver[i]);}rounds++;}
 stop=1;WaitForSingleObject(h,3000);printf("%s smc.hash rounds=%d bad=%d\n",bad||!rounds?"FAIL":"PASS",rounds,bad);return bad!=0;}
