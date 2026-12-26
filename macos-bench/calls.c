// calls.exe: ordinary direct calls between functions, the way game code calls its own helpers
#include <windows.h>
#include <stdio.h>
#define N __attribute__((noinline))
static double now(void){LARGE_INTEGER a,f;QueryPerformanceCounter(&a);QueryPerformanceFrequency(&f);return a.QuadPart*1e3/f.QuadPart;}
static N int leaf(int x){__asm__ volatile("");return x*3+1;}
static N int leaf2(int x){__asm__ volatile("");return x^5;}
static N int mid(int x){int r=leaf(x);__asm__ volatile("");return leaf2(r)+x;}
static N int top(int x){int r=mid(x);__asm__ volatile("");return mid(r)-x;}
static N int fib(int n){return n<2?n:fib(n-1)+fib(n-2);}
#define T(name,expr) {double best=1e9;int r=0;for(int k=0;k<5;k++){double t=now();expr;t=now()-t;if(t<best)best=t;}printf("%-14s %.2f ms (%d)\n",name,best,r&1);}
int main(void){fib(25);T("leaf calls",for(int i=0;i<5000000;i++)r+=leaf(i)) T("nested calls",for(int i=0;i<1000000;i++)r+=top(i)) T("fib(30)",r=fib(30)) return 0;}
