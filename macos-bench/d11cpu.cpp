// x64 D3D11 test: CPU-bound frame like an esports game. d11cpu.exe <draws> <seconds> <locks per draw>
#define COBJMACROS
#include <windows.h>
#include <d3d11.h>
#include <dxgi1_5.h>
#include <d3dcompiler.h>
#include <stdio.h>
#include <stdlib.h>
#include <vector>
#include <algorithm>
static double now(){LARGE_INTEGER c,f;QueryPerformanceCounter(&c);QueryPerformanceFrequency(&f);return 1e3*c.QuadPart/f.QuadPart;}
#define CK(x) {HRESULT h=(x);if(FAILED(h)){printf("fail %s %08lx\n",#x,h);return 1;}}
int main(int c,char**v){int draws=c>1?atoi(v[1]):3000;double secs=c>2?atof(v[2]):6;int locks=c>3?atoi(v[3]):4;
 WNDCLASSA wc={};wc.lpfnWndProc=DefWindowProcA;wc.lpszClassName="d11cpu";RegisterClassA(&wc);HWND w=CreateWindowA("d11cpu","d11cpu",WS_POPUP|WS_VISIBLE,40,40,640,400,0,0,0,0);
 ID3D11Device*d;ID3D11DeviceContext*x;CK(D3D11CreateDevice(0,D3D_DRIVER_TYPE_HARDWARE,0,0,0,0,D3D11_SDK_VERSION,&d,0,&x));
 IDXGIDevice*gd;d->QueryInterface(__uuidof(IDXGIDevice),(void**)&gd);IDXGIAdapter*a;gd->GetAdapter(&a);IDXGIFactory5*f;CK(a->GetParent(__uuidof(IDXGIFactory5),(void**)&f));
 BOOL tear=0;f->CheckFeatureSupport(DXGI_FEATURE_PRESENT_ALLOW_TEARING,&tear,sizeof tear);
 DXGI_SWAP_CHAIN_DESC1 s={};s.Width=640;s.Height=400;s.Format=DXGI_FORMAT_R8G8B8A8_UNORM;s.SampleDesc.Count=1;s.BufferUsage=DXGI_USAGE_RENDER_TARGET_OUTPUT;s.BufferCount=3;s.SwapEffect=DXGI_SWAP_EFFECT_FLIP_DISCARD;s.Flags=tear?DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING:0;
 IDXGISwapChain1*sc;CK(f->CreateSwapChainForHwnd(d,w,&s,0,0,&sc));
 const char*src="cbuffer C:register(b0){float4 p;float4 c;};float4 vs(uint i:SV_VertexID):SV_Position{return float4(p.x+(i&1)*.02,p.y+(i>>1)*.02,0,1);}float4 ps():SV_Target{return c;}";
 ID3DBlob*b1,*b2,*e;CK(D3DCompile(src,strlen(src),0,0,0,"vs","vs_5_0",0,0,&b1,&e));CK(D3DCompile(src,strlen(src),0,0,0,"ps","ps_5_0",0,0,&b2,&e));
 ID3D11VertexShader*vs;ID3D11PixelShader*ps;CK(d->CreateVertexShader(b1->GetBufferPointer(),b1->GetBufferSize(),0,&vs));CK(d->CreatePixelShader(b2->GetBufferPointer(),b2->GetBufferSize(),0,&ps));
 D3D11_BUFFER_DESC bd={256,D3D11_USAGE_DYNAMIC,D3D11_BIND_CONSTANT_BUFFER,D3D11_CPU_ACCESS_WRITE,0,0};ID3D11Buffer*cb[16];for(auto&q:cb)CK(d->CreateBuffer(&bd,0,&q));
 CRITICAL_SECTION cs;InitializeCriticalSection(&cs);std::vector<double> t;double pt=0,st=now(),last=st,warm=st+1500;
 for(int n=0;now()<st+secs*1000;n++){MSG m;while(PeekMessageA(&m,0,0,0,PM_REMOVE))DispatchMessageA(&m);
  ID3D11Texture2D*bb;sc->GetBuffer(0,__uuidof(ID3D11Texture2D),(void**)&bb);ID3D11RenderTargetView*rv;d->CreateRenderTargetView(bb,0,&rv);float k[4]={0,0,0,1};x->ClearRenderTargetView(rv,k);x->OMSetRenderTargets(1,&rv,0);
  D3D11_VIEWPORT vp={0,0,640,400,0,1};x->RSSetViewports(1,&vp);x->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP);x->VSSetShader(vs,0,0);x->PSSetShader(ps,0,0);
  for(int i=0;i<draws;i++){for(int l=0;l<locks;l++){EnterCriticalSection(&cs);LeaveCriticalSection(&cs);}ID3D11Buffer*q=cb[i&15];D3D11_MAPPED_SUBRESOURCE r;x->Map(q,0,D3D11_MAP_WRITE_DISCARD,0,&r);float*g=(float*)r.pData;g[0]=(i%97)/49.f-1;g[1]=(i%89)/45.f-1;g[2]=g[3]=0;g[4]=(n&63)/64.f;g[5]=i/(float)draws;g[6]=.5f;g[7]=1;x->Unmap(q,0);x->VSSetConstantBuffers(0,1,&q);x->PSSetConstantBuffers(0,1,&q);x->Draw(4,0);}
  rv->Release();bb->Release();double p0=now();CK(sc->Present(0,tear?DXGI_PRESENT_ALLOW_TEARING:0));double p1=now();if(p1>warm){pt+=p1-p0;t.push_back(p1-last);}last=p1;}
 std::sort(t.begin(),t.end());double sum=0;for(double q:t)sum+=q;size_t n=t.size();printf("RESULT draws=%d locks=%d tearing=%d cpu=%.2fms fps=%.0f p50=%.2fms p99=%.2fms present=%.2fms\n",draws,locks,tear,(sum-pt)/n,n*1000/sum,t[n/2],t[n*99/100],pt/n);return 0;}
