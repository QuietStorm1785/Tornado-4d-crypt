// ============================================================================
// src/tornado4d_crypt.cpp — command-line encrypt/decrypt utility
// ============================================================================
#include "tornado4d.hpp"
#include <cstdio>
#include <cstring>
#include <cstdlib>

using namespace tornado4d::v5;

static void usage(const char* p) {
  fprintf(stderr,"Usage:\n");
  fprintf(stderr,"  %s keygen <keyfile>\n",p);
  fprintf(stderr,"  %s encrypt [--pass <pw>] <keyfile> <in> <out>\n",p);
  fprintf(stderr,"  %s decrypt [--pass <pw>] <keyfile> <in> <out>\n",p);
  exit(1);
}

static void derive_key(const char* pass, size_t len, uint8_t key[64]) {
  uint8_t buf[64] = {0};
  size_t cp = len < 64 ? len : 64;
  memcpy(buf, pass, cp);
  for (int r = 0; r < 1000; ++r) {
    ExpandedKey ek; expand_key(buf, ek);
    Tweak t0{{0,0,0,0}}; encrypt_block(ek, t0, buf, buf); }
  memcpy(key, buf, 64); }

int main(int argc, char** argv) {
  if (argc < 2) usage(argv[0]);
  if (strcmp(argv[1],"keygen") == 0) {
    if (argc != 3) usage(argv[0]);
    FILE* f = fopen(argv[2],"wb"); uint8_t k[64];
    FILE* r = fopen("/dev/urandom","rb");
    if (!r) { fprintf(stderr,"no /dev/urandom\n"); return 1; }
    fread(k,1,64,r); fclose(r); fwrite(k,1,64,f); fclose(f);
    fprintf(stderr,"wrote 512-bit key to %s\n",argv[2]); return 0; }

  uint8_t key[64]; const char *kf, *inf, *outf;
  if (strcmp(argv[2],"--pass") == 0) {
    if (argc < 6) usage(argv[0]);
    derive_key(argv[3], strlen(argv[3]), key);
    kf="--pass"; inf=argv[4]; outf=argv[5];
  } else {
    if (argc < 5) usage(argv[0]);
    FILE* f = fopen((kf=argv[2]),"rb");
    if (!f||fread(key,1,64,f)!=64){fprintf(stderr,"bad key\n");return 1;}
    fclose(f); inf=argv[3]; outf=argv[4]; }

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

  usage(argv[0]); return 1;
}
