// x64 test: game-like CPU work under an x64 translator. Prints ms per item (lower is better).
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>
#include <immintrin.h>
#include <algorithm>
#include <vector>
static double now(){LARGE_INTEGER c,f;QueryPerformanceCounter(&c);QueryPerformanceFrequency(&f);return 1e3*c.QuadPart/f.QuadPart;}
static volatile uint64_t sink;static volatile double fsink;
#define T(name,...) {double b=1e9;for(int rep=0;rep<3;rep++){double t=now();__VA_ARGS__;t=now()-t;if(t<b)b=t;}printf("%-34s %8.1f\n",name,b);fflush(stdout);}
struct B{virtual uint64_t f(uint64_t)=0;};
template<int N>struct D:B{uint64_t f(uint64_t x)override{return x*(2*N+1)+(x>>(N&15));}};
template<int N>struct M{static void go(B**v){v[N]=new D<N>;M<N-1>::go(v);}};template<>struct M<-1>{static void go(B**){}};
static B*obj[512];
static __declspec(noinline) uint64_t rec(int n,uint64_t x){return n?rec(n-1,x*3+1)+n:x;}
typedef uint64_t(*fn)(void);static uint8_t*code;static int nf=20000;
int main(){M<511>::go(obj);static uint32_t idx[1<<16];uint32_t s=1;for(auto&i:idx){s=s*1664525+1013904223;i=s>>8;}
 T("virtual calls, 4 targets",uint64_t x=1;for(int i=0;i<60000000;i++)x=obj[idx[i&65535]&3]->f(x);sink=x)
 T("virtual calls, 512 targets",uint64_t x=1;for(int i=0;i<30000000;i++)x=obj[idx[i&65535]&511]->f(x);sink=x)
 T("deep calls and returns",uint64_t x=1;for(int i=0;i<1500000;i++)x+=rec(60,i);sink=x)
 T("API calls (x64 to native)",uint64_t x=1;for(int i=0;i<30000000;i++)x+=GetCurrentThreadId()+GetTickCount64();sink=x)
 CRITICAL_SECTION cs;InitializeCriticalSection(&cs);T("critical sections",for(int i=0;i<20000000;i++){EnterCriticalSection(&cs);sink=i;LeaveCriticalSection(&cs);})
 T("atomics",static volatile LONG64 a;for(int i=0;i<60000000;i++)InterlockedExchangeAdd64(&a,i))
 static float A[4096][16],R[4096][16];for(auto&m:A)for(int j=0;j<16;j++)m[j]=j*.01f+.1f;
 T("SSE matrix multiply",for(int k=0;k<4000;k++)for(int i=0;i<4095;i++)for(int r=0;r<4;r++){__m128 v=_mm_mul_ps(_mm_set1_ps(A[i][r*4]),_mm_loadu_ps(A[i+1]));v=_mm_add_ps(v,_mm_mul_ps(_mm_set1_ps(A[i][r*4+1]),_mm_loadu_ps(A[i+1]+4)));v=_mm_add_ps(v,_mm_mul_ps(_mm_set1_ps(A[i][r*4+2]),_mm_loadu_ps(A[i+1]+8)));v=_mm_add_ps(v,_mm_mul_ps(_mm_set1_ps(A[i][r*4+3]),_mm_loadu_ps(A[i+1]+12)));_mm_storeu_ps(R[i]+r*4,v);}fsink=R[7][3])
 T("scalar float, sqrt, convert",float x=1.5f;for(int i=0;i<60000000;i++){x=sqrtf(x*x+(float)(i&7))*.5f;if(x>100)x=1;}fsink=x)
 T("MIN/MAX/compare SSE",__m128 x=_mm_set1_ps(1),y=_mm_set1_ps(2);for(int i=0;i<120000000;i++){x=_mm_max_ps(_mm_min_ps(x,y),_mm_andnot_ps(_mm_cmplt_ps(x,y),y));y=_mm_add_ps(y,x);}fsink=_mm_cvtss_f32(y))
 std::vector<uint32_t> v(4000000),w;for(auto&q:v){s=s*1664525+1013904223;q=s;}T("sort (branches)",w=v;std::sort(w.begin(),w.end());sink=w[5])
 std::vector<uint32_t> ch(8000000);for(size_t i=0;i<ch.size();i++)ch[i]=(uint32_t)i;for(size_t i=ch.size()-1;i;i--){s=s*1664525+1013904223;std::swap(ch[i],ch[(s>>4)%i]);}T("pointer chase (memory)",uint32_t p=0;for(int i=0;i<8000000;i++)p=ch[p];sink=p)
 code=(uint8_t*)VirtualAlloc(0,nf*256,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);
 T("cold code: 20000 new functions",static int gen;gen++;for(int i=0;i<nf;i++){uint8_t*p=code+i*256,*q=p;*q++=0xB8;uint32_t k=i*7+gen;memcpy(q,&k,4);q+=4;for(int j=0;j<24;j++){*q++=0x05;memcpy(q,&k,4);q+=4;*q++=0x35;memcpy(q,&i,4);q+=4;}*q++=0xC3;}uint64_t x=0;for(int i=0;i<nf;i++)x+=((fn)(code+i*256))();sink=x)
 {uint8_t*p=(uint8_t*)VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);uint8_t c[]={0xB8,1,0,0,0,0xC3};memcpy(p,c,6);
 T("data written next to code, 100k",uint64_t x=0;for(int i=0;i<100000;i++){*(volatile uint32_t*)(p+2048)=i;x+=((fn)p)();}sink=x)}
 return 0;}
