#include <windows.h>
#include <stdio.h>
#include <setjmp.h>
static jmp_buf jb; static DWORD code; static ULONG_PTR addr;
static LONG CALLBACK veh(EXCEPTION_POINTERS*e){code=e->ExceptionRecord->ExceptionCode;addr=e->ExceptionRecord->ExceptionInformation[1];if(code!=0xc0000005)return 0;
 // unwind one leaf frame: return FALSE to the caller
 e->ContextRecord->Rip=*(DWORD64*)e->ContextRecord->Rsp;e->ContextRecord->Rsp+=8;e->ContextRecord->Rax=77;return -1;}
int main(void){AddVectoredExceptionHandler(1,veh);LONG(WINAPI*en)(void*)=(void*)GetProcAddress(GetModuleHandleA("ntdll"),"RtlEnterCriticalSection");
 int bad=0;for(int i=0;i<200;i++){code=0;LONG r=en((void*)0x1000);if(r!=77||code!=0xc0000005||addr!=0x1008)bad++;}printf("%s fault.in.fastpath r bad=%d code=%lx addr=%llx\n",bad?"FAIL":"PASS",bad,code,(long long)addr);return bad;}
