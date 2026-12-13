// kpool GPU scan kernel -- OpenCL C
// privkey k -> secp256k1 pubkey -> SHA256 -> RIPEMD160 -> bloom check.
// Each work-item strides: k = k_start + gid + j*global_size.

// p = 2^256 - 2^32 - 977 ; limbs are u32 little-endian
constant uint P[8] = {0xFFFFFC2Fu,0xFFFFFFFEu,0xFFFFFFFFu,0xFFFFFFFFu,
                     0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu};
// G affine, u32 LE limbs
// x = 79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
constant uint GX[8] = {0x16F81798u,0x59F2815Bu,0x2DCE28D9u,0x029BFCDBu,
                      0xCE870B07u,0x55A06295u,0xF9DCBBACu,0x79BE667Eu};
// y = 483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
constant uint GY[8] = {0xFB10D4B8u,0x9C47D08Fu,0xA6855419u,0xFD17B448u,
                      0x0E1108A8u,0x5DA4FBFCu,0x26A3C465u,0x483ADA77u};
// p-2 exponent, LE u32 limbs
constant uint PINV[8] = {0xFFFFFC2Du,0xFFFFFFFEu,0xFFFFFFFFu,0xFFFFFFFFu,
                        0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu};

typedef struct { uint v[8]; } fe;
typedef struct { fe x, y, z; } jac;

inline void fe_zero(fe *r){ for(int i=0;i<8;i++) r->v[i]=0; }
inline void fe_one(fe *r){ fe_zero(r); r->v[0]=1; }
inline void fe_copy(fe *d, const fe *s){ for(int i=0;i<8;i++) d->v[i]=s->v[i]; }
inline int fe_is_zero(const fe *a){ uint o=0; for(int i=0;i<8;i++) o|=a->v[i]; return o==0; }

inline int fe_cmp(const fe *a, const fe *b){
    for(int i=7;i>=0;i--)
        if(a->v[i]!=b->v[i]) return a->v[i]>b->v[i]?1:-1;
    return 0;
}

// r = a - b (mod p); a,b < p assumed. Result always < p.
inline void fe_sub(fe *r, const fe *a, const fe *b){
    ulong borrow=0;
    uint t[8];
    for(int i=0;i<8;i++){
        ulong ai=a->v[i], bi=(ulong)b->v[i]+borrow;
        if(ai>=bi){ t[i]=ai-bi; borrow=0; }
        else { t[i]=ai+0x100000000ull-bi; borrow=1; }
    }
    if(borrow){
        // add p back
        ulong c=0;
        for(int i=0;i<8;i++){
            ulong s=(ulong)t[i]+P[i]+c;
            r->v[i]=(uint)(s&0xFFFFFFFFull); c=s>>32;
        }
    } else {
        for(int i=0;i<8;i++) r->v[i]=(uint)t[i];
    }
}

// r = a + b (mod p); a,b < p. Handles carry fold + conditional sub.
inline void fe_add(fe *r, const fe *a, const fe *b){
    ulong t[9];
    ulong c=0;
    for(int i=0;i<8;i++){
        ulong s=(ulong)a->v[i]+b->v[i]+c;
        t[i]=s&0xFFFFFFFFull; c=s>>32;
    }
    t[8]=c;
    // fold bit256: 2^256 = 2^32 + 977 -> t[8]*(2^32+977)
    if(t[8]){
        ulong carry=t[8];
        ulong s0=(ulong)t[0]+carry*977ull;
        t[0]=s0&0xFFFFFFFFull; ulong c1=s0>>32;
        ulong s1=(ulong)t[1]+carry+c1;
        t[1]=s1&0xFFFFFFFFull; c1=s1>>32;
        for(int i=2;i<8;i++){ ulong s=(ulong)t[i]+c1; t[i]=s&0xFFFFFFFFull; c1=s>>32; }
        t[8]=c1; // at most tiny
        if(t[8]){ // extremely rare second fold
            ulong s0b=(ulong)t[0]+t[8]*977ull;
            t[0]=s0b&0xFFFFFFFFull; ulong d1=s0b>>32;
            ulong s1b=(ulong)t[1]+t[8]+d1;
            t[1]=s1b&0xFFFFFFFFull; d1=s1b>>32;
            for(int i=2;i<8;i++){ ulong s=(ulong)t[i]+d1; t[i]=s&0xFFFFFFFFull; d1=s>>32; }
            t[8]=0;
        }
    }
    fe rr; for(int i=0;i<8;i++) rr.v[i]=(uint)t[i];
    // conditional subtract p (value < 2p)
    int ge=1;
    for(int i=7;i>=0;i--){ if(rr.v[i]!=P[i]){ ge = rr.v[i]>P[i]; break; } }
    if(ge){
        ulong borrow=0; uint u[8];
        for(int i=0;i<8;i++){
            ulong ai=rr.v[i], bi=(ulong)P[i]+borrow;
            if(ai>=bi){ u[i]=ai-bi; borrow=0; } else { u[i]=ai+0x100000000ull-bi; borrow=1; }
        }
        for(int i=0;i<8;i++) r->v[i]=(uint)u[i];
    } else {
        for(int i=0;i<8;i++) r->v[i]=rr.v[i];
    }
}

// r = a + small m (<2^32)
inline void fe_add_small(fe *r, const fe *a, uint m){
    fe bb; fe_zero(&bb); bb.v[0]=m; fe_add(r,a,&bb);
}

// ---------- multiply ----------
inline void fe_mul(fe *r, const fe *a, const fe *b){
    ulong t[16];
    for(int i=0;i<16;i++) t[i]=0;
    for(int i=0;i<8;i++){
        ulong carry=0, ai=a->v[i];
        for(int j=0;j<8;j++){
            ulong cur=t[i+j]+ai*(ulong)b->v[j]+carry;
            t[i+j]=cur&0xFFFFFFFFull; carry=cur>>32;
        }
        t[i+8]+=carry;
    }
    // fold high half: h=t[8..15], r = lo + h*(2^32+977)
    // w = h*977 (<=10 limbs)
    ulong w[11]; for(int i=0;i<11;i++) w[i]=0;
    for(int i=0;i<8;i++){
        ulong cur=(ulong)t[8+i]*977ull + w[i];
        w[i]=cur&0xFFFFFFFFull; w[i+1]+=cur>>32;
    }
    // m[i] = t[i] + w[i] + h[i-1]   (h<<32 contributes at i+1)
    ulong m[13]; for(int i=0;i<13;i++) m[i]=0;
    for(int i=0;i<8;i++) m[i]+=t[i];
    for(int i=0;i<11;i++) m[i]+=w[i];
    for(int i=0;i<8;i++) m[i+1]+=(ulong)t[8+i];
    uint n[13]; ulong c=0;
    for(int i=0;i<13;i++){ ulong cur=m[i]+c; n[i]=(uint)(cur&0xFFFFFFFFull); c=cur>>32; }
    // fold limbs >=8 again: hi2 = n[8..12]
    ulong h2[5]={0,0,0,0,0};
    for(int i=8;i<13;i++) h2[i-8]=n[i];
    ulong w2[9]; for(int i=0;i<9;i++) w2[i]=0;
    for(int i=0;i<5;i++){
        ulong cur=(ulong)h2[i]*977ull + w2[i];
        w2[i]=cur&0xFFFFFFFFull; w2[i+1]+=cur>>32;
    }
    ulong m2[13]; for(int i=0;i<13;i++) m2[i]=0;
    for(int i=0;i<8;i++) m2[i]+=n[i];
    for(int i=0;i<9;i++) m2[i]+=w2[i];
    for(int i=0;i<5;i++) m2[i+1]+=h2[i];
    uint n2[13]; c=0;
    for(int i=0;i<13;i++){ ulong cur=m2[i]+c; n2[i]=(uint)(cur&0xFFFFFFFFull); c=cur>>32; }
    // any residual >=2^256 (n2[8..12]) is tiny (<2^40): fold once more
    ulong rem=0;
    for(int i=12;i>=8;i--) rem=(rem<<32)|(ulong)n2[i];
    if(rem){
        ulong add0=rem*977ull;
        ulong s=(ulong)n2[0]+add0; n2[0]=(uint)(s&0xFFFFFFFFull); ulong cc=s>>32;
        s=(ulong)n2[1]+rem+cc; n2[1]=(uint)(s&0xFFFFFFFFull); cc=s>>32;
        for(int i=2;i<8;i++){ s=(ulong)n2[i]+cc; n2[i]=(uint)(s&0xFFFFFFFFull); cc=s>>32; }
    }
    for(int i=0;i<8;i++) r->v[i]=n2[i];
    // conditional subtract p (up to 2 times for safety)
    for(int k=0;k<2;k++){
        int ge=1;
        for(int i=7;i>=0;i--){ if(r->v[i]!=P[i]){ ge=r->v[i]>P[i]; break; } }
        if(!ge) break;
        ulong borrow=0; uint u[8];
        for(int i=0;i<8;i++){
            ulong ai=r->v[i], bi=(ulong)P[i]+borrow;
            if(ai>=bi){ u[i]=ai-bi; borrow=0; } else { u[i]=ai+0x100000000ull-bi; borrow=1; }
        }
        for(int i=0;i<8;i++) r->v[i]=(uint)u[i];
    }
}

inline void fe_sqr(fe *r, const fe *a){ fe_mul(r,a,a); }

inline void fe_inv(fe *r, const fe *a){
    fe base,res; fe_copy(&base,a); fe_one(&res);
    for(int limb=7;limb>=0;limb--)
        for(int bit=31;bit>=0;bit--){
            fe_sqr(&res,&res);
            if((PINV[limb]>>bit)&1u) fe_mul(&res,&res,&base);
        }
    fe_copy(r,&res);
}

// ---------- Jacobian ----------
inline void jac_double(jac *r, const jac *p){
    if(fe_is_zero(&p->z)){ fe_copy(&r->x,&p->x); fe_copy(&r->y,&p->y); fe_zero(&r->z); return; }
    fe a,b,c,d,t,e,four_d,y1i;
    fe_sqr(&a,&p->x);            // A = X1^2
    fe_sqr(&b,&p->y);            // B = Y1^2
    fe_sqr(&c,&b);               // C = Y1^4
    fe_mul(&d,&p->x,&b);         // D = X1*Y1^2
    fe_add(&t,&a,&a); fe_add(&t,&t,&a);          // M = 3X1^2 (a=0)
    // Z3 = 2*Y1*Z1 must be computed BEFORE writing r->y (r may alias p)
    fe_mul(&r->z,&p->y,&p->z); fe_add(&r->z,&r->z,&r->z);
    fe_sqr(&r->x,&t);                          // M^2
    fe e8; fe_copy(&e8,&d); fe_add(&e8,&e8,&e8); fe_add(&e8,&e8,&e8); fe_add(&e8,&e8,&e8); // 8D
    fe_sub(&r->x,&r->x,&e8);                   // X3 = M^2 - 8D
    fe_add(&four_d,&d,&d); fe_add(&four_d,&four_d,&four_d);  // 4D
    fe_sub(&e,&four_d,&r->x);                  // 4D - X3
    fe_mul(&r->y,&t,&e);                       // M*(4D-X3)
    fe c8; fe_copy(&c8,&c); fe_add(&c8,&c8,&c8); fe_add(&c8,&c8,&c8); fe_add(&c8,&c8,&c8); // 8C
    fe_sub(&r->y,&r->y,&c8);                    // Y3
}

// mixed add: p (Jacobian) + (gx,gy) affine -> r
inline void jac_add_mixed(jac *r, const jac *p, const fe *gx, const fe *gy){
    if(fe_is_zero(&p->z)){ fe_copy(&r->x,gx); fe_copy(&r->y,gy); fe_one(&r->z); return; }
    fe z1z1,u2,s2,h,hh,i_,v_,rr,t3,y1i;
    fe_sqr(&z1z1,&p->z);
    fe_mul(&u2,gx,&z1z1);
    fe t; fe_mul(&t,&p->z,&z1z1);              // Z1^3
    fe_mul(&s2,gy,&t);                        // S2 = Y2*Z1^3
    fe_sub(&h,&u2,&p->x);                     // H = U2 - X1
    fe_sub(&rr,&s2,&p->y);                    // R = S2 - Y1  (use rr as R)
    fe tR; fe_copy(&tR,&rr);                  // keep R
    if(fe_is_zero(&h)){
        if(fe_is_zero(&tR)){ jac_double(r,p); return; }
        fe_zero(&r->z); fe_copy(&r->x,&p->x); fe_copy(&r->y,&p->y); return;
    }
    fe_sqr(&hh,&h);                           // H^2
    fe_mul(&i_,&hh,&h);                       // H^3
    fe_mul(&v_,&p->x,&hh);                    // V = X1*H^2
    fe_sqr(&rr,&tR);                          // R^2
    fe t2; fe_add(&t2,&v_,&v_);               // 2V
    fe_sub(&r->x,&rr,&i_); fe_sub(&r->x,&r->x,&t2);   // X3 = R^2 - H^3 - 2V
    fe_sub(&t3,&v_,&r->x);                    // V - X3
    fe_mul(&y1i,&p->y,&i_);                   // Y1*H^3 (before r->y write!)
    fe_mul(&r->y,&tR,&t3);                    // R*(V-X3)
    fe_sub(&r->y,&r->y,&y1i);                 // Y3
    fe_mul(&r->z,&p->z,&h);                   // Z3 = Z1*H
}

inline void scalar_mul_g(jac *r, const uint *k, int nbits){
    jac acc; fe_zero(&acc.z);
    fe gx,gy; for(int i=0;i<8;i++){ gx.v[i]=GX[i]; gy.v[i]=GY[i]; }
    int started=0;
    for(int bit=nbits-1;bit>=0;bit--){
        int b=(k[bit>>5]>>(bit&31))&1u;
        if(!started){
            if(b){ fe_copy(&acc.x,&gx); fe_copy(&acc.y,&gy); fe_one(&acc.z); started=1; }
            continue;
        }
        jac_double(&acc,&acc);
        if(b) jac_add_mixed(&acc,&acc,&gx,&gy);
    }
    if(!started){ fe_zero(&acc.x); fe_zero(&acc.y); fe_zero(&acc.z); }
    *r=acc;
}

inline void jac_to_affine(fe *ax, fe *ay, const jac *p){
    fe zi,z2,z3;
    fe_inv(&zi,&p->z);
    fe_sqr(&z2,&zi);
    fe_mul(&z3,&z2,&zi);
    fe_mul(ax,&p->x,&z2);
    fe_mul(ay,&p->y,&z3);
}

// ---------- SHA256 ----------
constant uint K256[64]={
0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u};

inline uint rotr(uint x,int n){return (x>>n)|(x<<(32-n));}

// msg: 33 or 65 bytes. out: 8 u32 (digest words, host order = BE value)
inline void sha256_pub(const uchar *msg, int mlen, uint *out){
    uint h[8]={0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
               0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
    int padlen = 1 + ((55 - mlen) & 63);   // 0x80 + zeros to reach 56 mod 64
    int total = mlen + padlen + 8;
    int nblocks = total/64;
    int lenpos = total - 8;                  // start of 8-byte length field
    for(int blk=0;blk<nblocks;blk++){
        uint w[64];
        for(int i=0;i<16;i++){
            uint v=0;
            for(int j=0;j<4;j++){
                int p=blk*64+i*4+j; uchar c=0;
                if(p<mlen) c=msg[p];
                else if(p==mlen) c=0x80;
                else if(p>=lenpos){
                    int lp=p-lenpos; // 0..7 within length field
                    c=(uchar)(((ulong)(mlen*8))>>(56-8*lp));
                }
                v=(v<<8)|c;
            }
            w[i]=v;
        }
        for(int i=16;i<64;i++){
            uint s0=rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>3);
            uint s1=rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>10);
            w[i]=w[i-16]+s0+w[i-7]+s1;
        }
        uint a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for(int i=0;i<64;i++){
            uint S1=rotr(e,6)^rotr(e,11)^rotr(e,25);
            uint ch=(e&f)^(~e&g);
            uint t1=hh+S1+ch+K256[i]+w[i];
            uint S0=rotr(a,2)^rotr(a,13)^rotr(a,22);
            uint mj=(a&b)^(a&c)^(b&c);
            uint t2=S0+mj;
            hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
        }
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
    }
    for(int i=0;i<8;i++) out[i]=h[i];
}

// ---------- RIPEMD160 ----------
constant uint R1[80]={
0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,
3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,
4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13};
constant uint R2[80]={
5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,
15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,
12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11};
constant uint S1[80]={
11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,
11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,
9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6};
constant uint S2[80]={
8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,
9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,
8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11};

inline uint rol(uint x,int n){return (x<<n)|(x>>(32-n));}
inline uint f1(uint x,uint y,uint z){return x^y^z;}
inline uint f2(uint x,uint y,uint z){return (x&y)|(~x&z);}
inline uint f3(uint x,uint y,uint z){return (x|~y)^z;}
inline uint f4(uint x,uint y,uint z){return (x&z)|(y&~z);}
inline uint f5(uint x,uint y,uint z){return x^(y|~z);}

inline uint bswap32(uint x){
    return ((x&0xFFu)<<24)|((x&0xFF00u)<<8)|((x>>8)&0xFF00u)|((x>>24)&0xFFu);
}

// in_words: 8 u32 sha256 digest words (big-endian values). RIPEMD-160 is
// an MD-family hash: message words are packed LITTLE-endian, so each
// digest word must be byte-swapped before use.
// out20: 20 bytes big-endian
inline void ripemd160(const uint *in_words, uchar *out20){
    uint h0=0x67452301u,h1=0xEFCDAB89u,h2=0x98BADCFEu,h3=0x10325476u,h4=0xC3D2E1F0u;
    uint x[16];
    for(int i=0;i<8;i++) x[i]=bswap32(in_words[i]);
    // LE-packed padding: byte32=0x80 -> word8 = 0x00000080;
    // 64-bit LE bit-length (256) occupies bytes 56-63 -> word14 = 256
    x[8]=0x00000080u;
    for(int i=9;i<14;i++) x[i]=0;
    x[14]=256u;
    x[15]=0u;
    uint al=h0,bl=h1,cl=h2,dl=h3,el=h4;
    uint ar=h0,br=h1,cr=h2,dr=h3,er=h4;
    for(int j=0;j<80;j++){
        int r=j>>4; uint fl,kl;
        if(r==0){fl=f1(bl,cl,dl);kl=0x00000000u;}
        else if(r==1){fl=f2(bl,cl,dl);kl=0x5A827999u;}
        else if(r==2){fl=f3(bl,cl,dl);kl=0x6ED9EBA1u;}
        else if(r==3){fl=f4(bl,cl,dl);kl=0x8F1BBCDCu;}
        else {fl=f5(bl,cl,dl);kl=0xA953FD4Eu;}
        uint t=rol(al+fl+x[R1[j]]+kl,S1[j])+el;
        al=el;el=dl;dl=rol(cl,10);cl=bl;bl=t;
        // right line, forward j order: f5,f4,f3,f2,f1
        int rr=j>>4; uint fr,kr;
        if(rr==0){fr=f5(br,cr,dr);kr=0x50A28BE6u;}
        else if(rr==1){fr=f4(br,cr,dr);kr=0x5C4DD124u;}
        else if(rr==2){fr=f3(br,cr,dr);kr=0x6D703EF3u;}
        else if(rr==3){fr=f2(br,cr,dr);kr=0x7A6D76E9u;}
        else {fr=f1(br,cr,dr);kr=0x00000000u;}
        uint tr=rol(ar+fr+x[R2[j]]+kr,S2[j])+er;
        ar=er;er=dr;dr=rol(cr,10);cr=br;br=tr;
    }
    uint t=h1+cl+dr;
    h1=h2+dl+er; h2=h3+el+ar; h3=h4+al+br; h4=h0+bl+cr; h0=t;
    uint hh[5]={h0,h1,h2,h3,h4};
    // RIPEMD-160 serializes each state word LITTLE-endian (MD-family)
    for(int i=0;i<5;i++){
        out20[i*4]=(uchar)(hh[i]);
        out20[i*4+1]=(uchar)(hh[i]>>8);
        out20[i*4+2]=(uchar)(hh[i]>>16);
        out20[i*4+3]=(uchar)(hh[i]>>24);
    }
}

// ---------- bloom ----------
inline int bloom_check(__global const uchar *bloom, uint nbits_mask,
                       const uchar *h){
    uint i0=((uint)h[0]|((uint)h[1]<<8)|((uint)h[2]<<16)|((uint)h[3]<<24))&nbits_mask;
    uint i1=((uint)h[7]|((uint)h[8]<<8)|((uint)h[9]<<16)|((uint)h[10]<<24))&nbits_mask;
    uint i2=((uint)h[14]|((uint)h[15]<<8)|((uint)h[16]<<16)|((uint)h[17]<<24))&nbits_mask;
    return ((bloom[i0>>3]>>(i0&7))&1)&&
           ((bloom[i1>>3]>>(i1&7))&1)&&
           ((bloom[i2>>3]>>(i2&7))&1);
}

// ---------- helpers ----------
inline void add_u64_to_limbs(uint *kl, ulong v){
    ulong a=(ulong)kl[0]+(ulong)(v&0xFFFFFFFFull);
    kl[0]=(uint)(a&0xFFFFFFFFull);
    ulong b=(ulong)kl[1]+(ulong)(v>>32)+(a>>32);
    kl[1]=(uint)(b&0xFFFFFFFFull);
    ulong c=b>>32;
    for(int i=2;i<8&&c;i++){ ulong t=(ulong)kl[i]+c; kl[i]=(uint)(t&0xFFFFFFFFull); c=t>>32; }
}

// ---------- fast sequential-scan kernel ----------
// Each work-item scans a contiguous run of up to RUN keys:
// ONE scalar multiplication, then RUN-1 cheap mixed additions
// (P += G), then ONE batch inversion (Montgomery trick) to get all
// affine coords. Per-key EC cost drops ~100x vs per-key scalar mult.
#define RUN 32

__kernel void scan_keys_seq(
    __global const uint *k_start,   // 8 limbs LE
    uint nbits,
    ulong total_keys,
    uint run_len,                    // <= RUN
    __global const uchar *bloom,
    uint bloom_mask,
    __global uint4 *out_keys,
    __global uint *out_count,
    uint max_out)
{
    uint gid=get_global_id(0);
    ulong block0=(ulong)gid*(ulong)run_len;
    if(block0>=(ulong)total_keys) return;
    ulong n=(ulong)total_keys-block0;
    if(n>(ulong)run_len) n=(ulong)run_len;

    uint kl[8];
    for(int i=0;i<8;i++) kl[i]=k_start[i];
    add_u64_to_limbs(kl,block0);

    fe gx,gy; for(int i=0;i<8;i++){ gx.v[i]=GX[i]; gy.v[i]=GY[i]; }

    // generate n consecutive points: P_i = (k0+i)*G
    fe xs[RUN], ys[RUN], zs[RUN];
    uint4 kv[RUN];
    jac P;
    scalar_mul_g(&P,kl,(int)nbits);
    if(fe_is_zero(&P.z)){ fe_zero(&xs[0]); fe_zero(&ys[0]); fe_one(&zs[0]); }
    for(ulong i=0;i<n;i++){
        if(i>0 || !fe_is_zero(&P.z)){
            fe_copy(&xs[i],&P.x); fe_copy(&ys[i],&P.y); fe_copy(&zs[i],&P.z);
        }
        kv[i]=((uint4)(kl[0],kl[1],kl[2],kl[3]));
        jac_add_mixed(&P,&P,&gx,&gy);
        add_u64_to_limbs(kl,1ull);
    }
    // batch-invert zs[0..n): prefix products, one fe_inv, unwind.
    // (a zero Z would poison the product; the i==0 infinity case was
    //  replaced by zs=1 above, and no other key in range can be ~0 mod n)
    fe tmp[RUN]; fe acc; fe_one(&acc);
    for(ulong i=0;i<n;i++){ fe_copy(&tmp[i],&acc); fe_mul(&acc,&acc,&zs[i]); }
    fe_inv(&acc,&acc);
    for(int i=(int)n-1;i>=0;i--){
        fe t1; fe_mul(&t1,&acc,&tmp[i]);
        fe_mul(&acc,&acc,&zs[i]);
        fe_copy(&zs[i],&t1);   // zs[i] now holds Z_i^{-1}
    }
    // affine coords + hash + bloom for each key
    for(ulong i=0;i<n;i++){
        if(fe_is_zero(&zs[i])) continue;   // dummy infinity slot
        fe z2,t2,ax,ay;
        fe_sqr(&z2,&zs[i]);
        fe_mul(&ax,&xs[i],&z2);
        fe_mul(&t2,&z2,&zs[i]);
        fe_mul(&ay,&ys[i],&t2);
        uchar msg[65];
        int yodd=ay.v[0]&1u;
        msg[0]=yodd?(uchar)0x03:(uchar)0x02;
        for(int b=0;b<8;b++){
            uint xw=ax.v[7-b];
            msg[1+b*4]=(uchar)(xw>>24);msg[2+b*4]=(uchar)(xw>>16);
            msg[3+b*4]=(uchar)(xw>>8);msg[4+b*4]=(uchar)(xw);
        }
        uint digest[8]; uchar h20[20];
        sha256_pub(msg,33,digest);
        ripemd160(digest,h20);
        int hit=bloom_check(bloom,bloom_mask,h20);
        if(!hit){
            msg[0]=0x04;
            for(int b=0;b<8;b++){
                uint xw=ax.v[7-b], yw=ay.v[7-b];
                msg[1+b*4]=(uchar)(xw>>24);msg[2+b*4]=(uchar)(xw>>16);
                msg[3+b*4]=(uchar)(xw>>8);msg[4+b*4]=(uchar)(xw);
                msg[33+b*4]=(uchar)(yw>>24);msg[34+b*4]=(uchar)(yw>>16);
                msg[35+b*4]=(uchar)(yw>>8);msg[36+b*4]=(uchar)(yw);
            }
            sha256_pub(msg,65,digest);
            ripemd160(digest,h20);
            hit=bloom_check(bloom,bloom_mask,h20);
        }
        if(hit){
            uint slot=atomic_inc(out_count);
            if(slot<max_out) out_keys[slot]=kv[i];
        }
    }
}
