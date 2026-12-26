// cold.exe <functions> <rounds> [repeat passes]: time to translate new code. Each round is fresh memory
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static double now(){LARGE_INTEGER c,f;QueryPerformanceCounter(&c);QueryPerformanceFrequency(&f);return 1e3*c.QuadPart/f.QuadPart;}
int main(int c,char**v){int n=c>1?atoi(v[1]):20000,r=c>2?atoi(v[2]):5,ag=c>3?atoi(v[3]):1;long long sum=0;setvbuf(stdout,0,_IONBF,0);
 // push rbx; mov ebx,imm; lea eax,[rcx+rbx]; imul eax,imm8; cmp eax,imm; jl +3; xor eax,ebx; nop; movd xmm0,eax; paddd xmm0,xmm0; movd edx,xmm0; add eax,edx; pop rbx; ret
 unsigned char t[]={0x53,0xbb,0,0,0,0,0x8d,0x04,0x19,0x6b,0xc0,0,0x3d,0,1,0,0,0x7c,3,0x31,0xd8,0x90,0x66,0x0f,0x6e,0xc0,0x66,0x0f,0xfe,0xc0,0x66,0x0f,0x7e,0xc2,0x01,0xd0,0x5b,0xc3};
 for(int k=0;k<r;k++){unsigned char*p=(unsigned char*)VirtualAlloc(0,n*64,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);memset(p,0xcc,n*64);for(int i=0;i<n;i++){memcpy(p+i*64,t,sizeof t);*(int*)(p+i*64+2)=i*7+k;p[i*64+11]=i&63;}DWORD o;VirtualProtect(p,n*64,PAGE_EXECUTE_READ,&o);
  double a=now();for(int i=0;i<n;i++)sum+=((int(*)(int))(p+i*64))(i);double b=now();for(int q=0;q<ag;q++)for(int i=0;i<n;i++)sum+=((int(*)(int))(p+i*64))(i);double e=now();printf("cold %.0f again %.0f ns per function\n",(b-a)*1e6/n,(e-b)*1e6/n/ag);}
 return sum==42;}
