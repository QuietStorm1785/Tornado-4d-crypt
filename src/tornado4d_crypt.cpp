// ============================================================================
// src/tornado4d_crypt.cpp — command-line encrypt/decrypt utility
// ============================================================================
#include "tornado4d.hpp"
#include "tornado4d_kdf.hpp"
#include <cstdio>
#include <cstring>
#include <cstdlib>

using namespace tornado4d::v5;

static void usage(const char* p) {
  fprintf(stderr,"Usage:\n");
  fprintf(stderr,"  %s keygen <keyfile>\n",p);
  fprintf(stderr,"  %s encrypt [--pass <pw>] [--mem <KB>] [--passes <N>] <keyfile> <in> <out>\n",p);
  fprintf(stderr,"  %s decrypt [--pass <pw>] [--mem <KB>] [--passes <N>] <keyfile> <in> <out>\n",p);
  fprintf(stderr,"Defaults: --mem 4096 --passes 3\n");
  exit(1); }

int main(int argc, char** argv) {
  if (argc < 2) usage(argv[0]);
  if (strcmp(argv[1],"keygen") == 0) {
    if (argc != 3) usage(argv[0]); uint8_t k[64];
    FILE* r = fopen("/dev/urandom","rb");
    if (!r||fread(k,1,64,r)!=64) { fprintf(stderr,"rng error\n"); return 1; }
    FILE* f = fopen(argv[2],"wb"); fwrite(k,1,64,f);
    fclose(r); fclose(f);
    fprintf(stderr,"wrote 512-bit key to %s\n",argv[2]); return 0; }

  uint32_t mem_kb = 4096, passes = 3;
  const char* password = NULL;
  int arg = 2;
  while (arg < argc && argv[arg][0] == '-') {
    if (strcmp(argv[arg],"--pass") == 0 && arg + 1 < argc)
      { password = argv[arg+1]; arg += 2; }
    else if (strcmp(argv[arg],"--mem") == 0 && arg + 1 < argc)
      { mem_kb = (uint32_t)atol(argv[arg+1]); arg += 2; }
    else if (strcmp(argv[arg],"--passes") == 0 && arg + 1 < argc)
      { passes = (uint32_t)atol(argv[arg+1]); arg += 2; }
    else break; }

  uint8_t key[64]; const char *kf, *inf, *outf;
  if (password) {
    if (arg + 2 > argc) usage(argv[0]);
    kf = "--pass"; inf = argv[arg]; outf = argv[arg+1];
    uint8_t salt[16]; memset(salt,0,16);
    tornado4d::v5::kdf::derive(mem_kb, passes,
                                (uint8_t*)password, strlen(password),
                                salt, key);
  } else {
    if (arg + 3 > argc) usage(argv[0]);
    kf = argv[arg];
    inf = argv[arg+1];
    outf = argv[arg+2];
    FILE* f = fopen(kf,"rb");
    if (!f||fread(key,1,64,f)!=64){fprintf(stderr,"bad key\n");return 1;}
    fclose(f); }

  ExpandedKey ek; expand_key(key, ek);

  if (strcmp(argv[1],"encrypt") == 0) {
    FILE* fi = fopen(inf,"rb"); FILE* fo = fopen(outf,"wb");
    if (!fi||!fo) { fprintf(stderr,"file error\n"); return 1; }
    size_t len=0,cap=1024; uint8_t* buf=(uint8_t*)malloc(cap);
    int ch; while((ch=fgetc(fi))!=EOF) {
      if (len>=cap) { cap*=2; buf=(uint8_t*)realloc(buf,cap); }
      buf[len++]=(uint8_t)ch; }
    fclose(fi);
    uint8_t nonce[16]={0}, tag[32], *ct=(uint8_t*)malloc(len+256);
    tae_seal(ek,nonce,NULL,0,buf,len,ct,tag);
    fwrite(ct,1,len,fo); fwrite(tag,1,32,fo);
    free(ct); free(buf); fclose(fo);
    fprintf(stderr,"encrypted %zu bytes -> %s\n",len,outf); return 0; }

  if (strcmp(argv[1],"decrypt") == 0) {
    FILE* fi = fopen(inf,"rb"); FILE* fo = fopen(outf,"wb");
    if (!fi||!fo) { fprintf(stderr,"file error\n"); return 1; }
    fseek(fi,0,SEEK_END); long total=ftell(fi);
    if (total<33) { fprintf(stderr,"too short\n"); return 1; }
    size_t cl=(size_t)total-32; fseek(fi,0,SEEK_SET);
    uint8_t*ct=(uint8_t*)malloc(cl+4); uint8_t tag[32];
    fread(ct,1,cl,fi); fread(tag,1,32,fi); fclose(fi);
    uint8_t nonce[16]={0},*pt=(uint8_t*)malloc(cl+4);
    bool ok=tae_open(ek,nonce,NULL,0,ct,cl,tag,pt);
    if(!ok){fprintf(stderr,"DECRYPT FAILED\n");free(ct);free(pt);return 1;}
    fwrite(pt,1,cl,fo); free(ct); free(pt); fclose(fo);
    fprintf(stderr,"decrypted %zu bytes -> %s\n",cl,outf); return 0; }
  usage(argv[0]); return 1; }
