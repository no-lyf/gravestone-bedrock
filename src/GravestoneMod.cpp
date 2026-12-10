

#include <pl/Mod.hpp>
#include <pl/Logger.hpp>

#include "item_textures.inc"
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cctype>
#include <ctime>
#include <map>
#include <mutex>
#include <string>
#include <tuple>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <link.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <dlfcn.h>
#include "shadowhook.h"

#include "creative_inventory/creative_inventory.hpp"

using namespace creative_inventory;

enum HookTier { TIER_NONE=0, TIER_SHARED=1, TIER_PRELOADER=2, TIER_TRAMPOLINE=3 };
struct HookRecord { void* handle; void* target; void* detour; void* trampoline; int tier; unsigned char saved[16]; };
static HookRecord gHookRecords[32];
static int gHookRecordCount=0;
typedef int  (*PLHookFn)(void*,void*,void**,int);
typedef bool (*PLUnhookFn)(void*,void*);
static PLHookFn gPLHook=nullptr;
static PLUnhookFn gPLUnhook=nullptr;
static bool gPLHookResolved=false;
static void resolvePreLoaderHook(){
    if(gPLHookResolved) return; gPLHookResolved=true;
    void* h=dlopen("libpreloader.so",RTLD_NOLOAD|RTLD_NOW);
    if(!h) h=RTLD_DEFAULT;
    const char* hn[]={"pl_hook","_ZN2pl4hook7pl_hookEPvS1_PS1_NS0_8PriorityE","_ZN2pl6memory4hookEPvS1_PS1_NS0_12HookPriorityE"};
    for(const char* n:hn){ gPLHook=(PLHookFn)dlsym(h,n); if(gPLHook) break; }
    const char* un[]={"pl_unhook","_ZN2pl4hook9pl_unhookEPvS1_S1_","_ZN2pl6memory7unhookEPvS1_S1_"};
    for(const char* n:un){ gPLUnhook=(PLUnhookFn)dlsym(h,n); if(gPLUnhook) break; }
}
static bool pcRelativeInsn(uint32_t i){
    if((i&0xFC000000u)==0x14000000u) return true;
    if((i&0xFC000000u)==0x94000000u) return true;
    if((i&0x9F000000u)==0x10000000u) return true;
    if((i&0x9F000000u)==0x90000000u) return true;
    if((i&0x3B000000u)==0x18000000u) return true;
    if((i&0x7E000000u)==0x34000000u) return true;
    if((i&0x7E000000u)==0x36000000u) return true;
    if((i&0xFF000010u)==0x54000000u) return true;
    return false;
}
struct BranchStub { uint32_t ldr; uint32_t br; uint64_t addr; };
static void emitBranch(void* at,void* where){
    BranchStub s; s.ldr=0x58000050u; s.br=0xD61F0200u; s.addr=(uint64_t)where;
    std::memcpy(at,&s,sizeof(s));
    __builtin___clear_cache((char*)at,(char*)at+16);
}
static void* installInlineTrampoline(void* target,void* detour,void** outOrig,unsigned char saved[16]){
    const uint32_t* ins=(const uint32_t*)target;
    for(int i=0;i<4;i++) if(pcRelativeInsn(ins[i])) return nullptr;
    void* page=mmap(nullptr,4096,PROT_READ|PROT_WRITE|PROT_EXEC,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(page==MAP_FAILED) return nullptr;
    unsigned char* tr=(unsigned char*)page;
    std::memcpy(saved,target,16);
    std::memcpy(tr,saved,16);
    emitBranch(tr+16,(unsigned char*)target+16);
    __builtin___clear_cache((char*)tr,(char*)tr+32);
    *outOrig=tr;
    uintptr_t pg=(uintptr_t)target & ~(uintptr_t)4095;
    mprotect((void*)pg,4096,PROT_READ|PROT_WRITE|PROT_EXEC);
    emitBranch(target,detour);
    return (void*)0x1;
}
static void* bcHook(void* target,void* detour,void** orig){
    if(!target||!detour) return nullptr;
    void* handle=nullptr; int tier=TIER_NONE;
    unsigned char saved[16]={0}; void* trampoline=nullptr;
    handle=shadowhook_hook_func_addr(target,detour,orig);
    if(handle) tier=TIER_SHARED;
    if(!handle){
        resolvePreLoaderHook();
        if(gPLHook){
            int rc=gPLHook(target,detour,orig,0);
            if(rc==0){ handle=target; tier=TIER_PRELOADER; }
        }
    }
    if(!handle){
        void* ignored=nullptr; void** op=orig?orig:&ignored;
        handle=installInlineTrampoline(target,detour,op,saved);
        if(handle){ tier=TIER_TRAMPOLINE; trampoline=*op; }
    }
    if(handle && gHookRecordCount<32){
        HookRecord& r=gHookRecords[gHookRecordCount++];
        r.handle=handle; r.target=target; r.detour=detour;
        r.trampoline=trampoline; r.tier=tier;
        std::memcpy(r.saved,saved,16);
    }
    if(!handle) ;
    return handle;
}
static void bcUnhook(void* handle){
    if(!handle) return;
    for(int i=0;i<gHookRecordCount;i++){
        HookRecord& r=gHookRecords[i];
        if(r.handle!=handle) continue;
        if(r.tier==TIER_SHARED) shadowhook_unhook(handle);
        else if(r.tier==TIER_PRELOADER){ if(gPLUnhook) gPLUnhook(r.target,r.detour); }
        else if(r.tier==TIER_TRAMPOLINE){
            uintptr_t pg=(uintptr_t)r.target & ~(uintptr_t)4095;
            mprotect((void*)pg,4096,PROT_READ|PROT_WRITE|PROT_EXEC);
            std::memcpy(r.target,r.saved,16);
            __builtin___clear_cache((char*)r.target,(char*)r.target+16);
            if(r.trampoline) munmap(r.trampoline,4096);
        }
        r.handle=nullptr; return;
    }
    shadowhook_unhook(handle);
}

extern "C" __attribute__((naked, used)) void fakeReqInvokeStub(){
    asm volatile(
        "stp xzr, xzr, [x1, #0]\n"
        "stp xzr, xzr, [x1, #16]\n"
        "stp xzr, xzr, [x1, #32]\n"
        "stp xzr, xzr, [x1, #48]\n"
        "ret\n"
    );
}
extern "C" __attribute__((used)) void fakeReqNoopStub(void*){}

static uintptr_t gBase=0;
static size_t gModuleSize=0;
static int find_base(struct dl_phdr_info* i,size_t,void*){
    const char* n=i->dlpi_name?i->dlpi_name:"";
    if(strstr(n,"libminecraftpe.so")){
        gBase=(uintptr_t)i->dlpi_addr;
        for(ElfW(Half) p=0;p<i->dlpi_phnum;++p)
            if(i->dlpi_phdr[p].p_type==PT_LOAD)
                gModuleSize=std::max(gModuleSize,(size_t)i->dlpi_phdr[p].p_vaddr+(size_t)i->dlpi_phdr[p].p_memsz);
    }
    return 0;
}
static uint8_t gBuildId[20]={0}; static bool gBuildIdOk=false;
static constexpr uint8_t kBuildId70[20]={
    0xc4,0x9c,0xfa,0x3e,0x05,0x86,0x91,0x04,0xc8,0x91,
    0x54,0x06,0xb8,0x86,0x59,0x45,0xb9,0xd9,0xc8,0xa7}; 
static bool gIs70=false;
static int find_build_id(struct dl_phdr_info* i,size_t,void*){
    const char* n=i->dlpi_name?i->dlpi_name:"";
    if(!strstr(n,"libminecraftpe.so")) return 0;
    for(ElfW(Half) p=0;p<i->dlpi_phnum;++p){
        const auto& ph=i->dlpi_phdr[p];
        if(ph.p_type!=PT_NOTE || ph.p_filesz<36 || ph.p_filesz>1048576) continue;
        const uint8_t* notes=(const uint8_t*)((uintptr_t)i->dlpi_addr+ph.p_vaddr);
        size_t off=0,total=(size_t)ph.p_filesz;
        while(off+12<=total){
            uint32_t namesz=0,descsz=0,type=0;
            std::memcpy(&namesz,notes+off,4);
            std::memcpy(&descsz,notes+off+4,4);
            std::memcpy(&type,notes+off+8,4);
            size_t no=off+12;
            if(namesz>total-no || namesz>1024) break;
            size_t np=(namesz+3u)&~size_t(3u); if(np>total-no) break;
            size_t dno=no+np; if(descsz>total-dno) break;
            if(type==NT_GNU_BUILD_ID && namesz==4 && descsz==20 && std::memcmp(notes+no,"GNU",4)==0){
                std::memcpy(gBuildId,notes+dno,20); gBuildIdOk=true; return 0;
            }
            size_t dp=(descsz+3u)&~size_t(3u); if(dp>total-dno) break;
            off=dno+dp;
        }
    }
    return 0;
}

struct RxRange { uintptr_t start, end; };
static RxRange gReadableMem[16384]; static int gReadableMemCount=0;
static int rxRangeCmp(const void* a,const void* b){
    uintptr_t sa=((const RxRange*)a)->start, sb=((const RxRange*)b)->start;
    return (sa>sb)-(sa<sb);
}
static void collectReadableMem(){
    gReadableMemCount=0;
    FILE* f=fopen("/proc/self/maps","r");
    if(!f) return;
    char line[512];
    while(fgets(line,sizeof(line),f)){
        unsigned long start=0,end=0;
        if(sscanf(line,"%lx-%lx",&start,&end)!=2) continue;
        const char* perms=strchr(line,' ');
        if(!perms) continue; ++perms;
        if(perms[0]!='r' || end<=start) continue;
        if(gReadableMemCount<16384){
            gReadableMem[gReadableMemCount].start=(uintptr_t)start;
            gReadableMem[gReadableMemCount].end=(uintptr_t)end;
            ++gReadableMemCount;
        }
    }
    fclose(f);
    if(gReadableMemCount>1)
        qsort(gReadableMem,(size_t)gReadableMemCount,sizeof(RxRange),rxRangeCmp);
}
static bool readableMem(uintptr_t ptr,size_t len){
    if(ptr==0 || len==0) return false;
    ptr &= 0x00FFFFFFFFFFFFFFULL;
    int lo=0,hi=gReadableMemCount-1,idx=-1;
    while(lo<=hi){
        int mid=lo+(hi-lo)/2;
        if(gReadableMem[mid].start<=ptr){ idx=mid; lo=mid+1; } else hi=mid-1;
    }
    if(idx<0) return false;
    uintptr_t e=gReadableMem[idx].end;
    return ptr+len<=e && ptr+len>ptr;
}
static bool ptrOk(const void* p,size_t len=8){
    if(!p || (uintptr_t)p<0x10000) return false;
    if(readableMem((uintptr_t)p,len)) return true;
    collectReadableMem();
    return readableMem((uintptr_t)p,len);
}

static uintptr_t pRegisterItemWrapper=0,pItemInstCtor=0,pItemStackCopyCtor=0,
                 pStringInit=0,pTagCopy=0,pNetIdNext=0,pAddRecipe=0,pAddShapedWrapper=0,
                 pJsonParseCStr=0,pJsonParseStr=0,pAssetOpen=0,pAssetRead=0,pAssetLen=0,pAssetLen64=0,
                 pAssetSeek64=0,pAssetClose=0,pAssetOpenFd64=0,
                 pSetCreativeCategory=0,pItemCtor=0;
static uintptr_t pServerPlayerDie=0,pGetDimension=0,pGetBlockSource=0,pGetArmor=0,
                 pGMdestroyBlock=0,pGMuseItem=0,pGMuseItemOn=0,pDropEquipSrcFn=0,pDropEquipNoArgFn=0,pDropAllInvFn=0,pPlayerDropFn=0,pActorGetFlag=0,pEquipDropper=0,pSlot165Loop=0,pSpawnDropHelper=0,pI18nGet=0,pI18nGetParams=0,pBlockLegacyDesc=0;

static void* gServerPlayerVptr=nullptr;

static constexpr uintptr_t kEmptyItemRva   = 0x142f41a8ULL; 
static constexpr uintptr_t kItemInstVtable = 0x13e74bf0ULL;
static constexpr uintptr_t kShapedRecipeVtable    = 0x13e5c5b8ULL;
static constexpr uintptr_t kShapedRecipeVtableLo  = 0x13e5c000ULL;
static constexpr uintptr_t kShapedRecipeVtableHi  = 0x13e5d000ULL;
static constexpr uintptr_t kDataRelRoLo = 0x138714c0ULL;
static constexpr uintptr_t kDataRelRoHi = 0x140f8540ULL;

static void resolveRvas(){
    auto R=[&](uintptr_t rva)->uintptr_t{ return rva? gBase+rva : 0; };
    pRegisterItemWrapper = R(0x0fcc9328);
    pItemInstCtor        = R(0x0ffe2640);
    pItemStackCopyCtor   = R(0x0ffe483c);
    pStringInit          = R(0x07ba4b88);
    pTagCopy             = R(0x13627174);
    pNetIdNext           = R(0x0fd3d504);
    pAddRecipe           = R(0x0fd72ac8);
    pAddShapedWrapper    = R(0x0fd70524);
    pJsonParseCStr       = R(0x07aadcc4);
    pJsonParseStr        = R(0x07aad944);
    pAssetOpen           = R(0x13848e20);
    pAssetRead           = R(0x13848e40);
    pAssetLen            = R(0x13848e30);
    pAssetLen64          = R(0x1384abf0);
    pAssetSeek64         = R(0x1384ac20);
    pAssetClose          = R(0x1384ac10);
    pAssetOpenFd64       = R(0x1384ac00);
    pSetCreativeCategory = R(0x0ffcaed4);
    pItemCtor            = R(0x0ffc7dc0);
    pServerPlayerDie     = R(0x0ecdb500);
    pGetDimension        = R(0x0f55f42c);
    pGetBlockSource      = R(0x0f55faa8);
    pGetArmor            = R(0x0f5780e4);
    pGMdestroyBlock      = R(0x0f99ce80);
    pGMuseItem           = R(0x0f99f958);
    pGMuseItemOn         = R(0x0f99eac8);
    pDropEquipSrcFn      = R(0x0fc11254);
    pEquipDropper        = R(0x0f2b58a0);
    pSlot165Loop         = R(0x0fadbf74);
    pSpawnDropHelper     = R(0x0f580b74);
    pI18nGet             = R(0x0c3aebd0);
    pI18nGetParams       = R(0x0c3af648);
    pBlockLegacyDesc     = R(0x10291838);   
    pDropEquipNoArgFn    = R(0x0ece28e8);   
    pDropAllInvFn        = R(0x0fadc0fc);   
    pPlayerDropFn        = R(0x0fc10da4);   
    pActorGetFlag        = R(0x0f568d88);   
    if(gBase) gServerPlayerVptr=(void*)(gBase+0x13d93820ULL); 
}

static void localHashedCtor70(void* out,const std::string& s){
    unsigned char* o=(unsigned char*)out;
    std::memset(o,0,0x30);
    using CslStringInitFnT=void(*)(void*,const char*,size_t);
    if(pStringInit) ((CslStringInitFnT)pStringInit)(o+8,s.data(),s.size());
    uint64_t h=0;
    if(!s.empty()){
        h=0xcbf29ce484222325ULL;
        const unsigned char* d=(const unsigned char*)s.data();
        for(size_t i=0;i<s.size();i++) h=(h*0x100000001b3ULL)^d[i];
    }
    std::memcpy(o,&h,8);
}
static void* localHashedGetStr70(void* hs){ return (char*)hs+8; }

static std::string cslToString(const void* p){
    if(!p || !ptrOk(p,24)) return {};
    const unsigned char* b=(const unsigned char*)p;
    if((b[0]&1)==0){ size_t n=b[0]>>1; if(n>22) return {}; return std::string((const char*)b+1,n); }
    const char* data=nullptr; size_t n=0;
    std::memcpy(&data,b+16,8); std::memcpy(&n,b+8,8);
    if(!data || n>1u<<20 || !ptrOk(data,n)) return {};
    return std::string(data,n);
}

static const char* kGraveBlockId    = "minecraft:gravestone";
static const char* kObituaryId      = "minecraft:gravestone_obituary";
static constexpr int kObituaryNumericId   = 7102;

struct VirtualAsset { const uint8_t* data; size_t size; size_t pos; uint64_t magic; };
static constexpr uint64_t kVAMagic=0x4243415252415654ULL;
static std::atomic<int> gVAActive{0};
static std::mutex gVAMutex;
static std::unordered_set<VirtualAsset*> gVASet;
static std::unordered_map<std::string,const std::vector<uint8_t>*> gPatchedCache;

using AssetOpenFn  = void*(*)(void*,const char*,int);
using AssetReadFn  = int(*)(void*,void*,size_t);
using AssetLenFn   = int(*)(void*);
using AssetLen64Fn = int64_t(*)(void*);
using AssetSeek64Fn= int64_t(*)(void*,int64_t,int);
using AssetCloseFn = void(*)(void*);
using AssetOpenFd64Fn = int(*)(void*,int64_t*,int64_t*);
static AssetOpenFn gOrigOpen=nullptr; static AssetReadFn gOrigRead=nullptr;
static AssetLenFn gOrigLen=nullptr; static AssetLen64Fn gOrigLen64=nullptr;
static AssetSeek64Fn gOrigSeek64=nullptr; static AssetCloseFn gOrigClose=nullptr;
static AssetOpenFd64Fn gOrigOpenFd64=nullptr;
static void* gAssetHooks[7]={nullptr};

static VirtualAsset* asVA(void* a){
    if(gVAActive.load(std::memory_order_acquire)==0) return nullptr;
    std::lock_guard<std::mutex> lk(gVAMutex);
    auto it=gVASet.find(reinterpret_cast<VirtualAsset*>(a));
    return it==gVASet.end()?nullptr:*it;
}
static bool brCountBase(const uint8_t* d,size_t n,uint32_t& cnt,size_t& base){
    if(n<16||std::memcmp(d,"\x7d\x27\x25\xb1\xa0\x52\x70\x26",8)) return false;
    std::memcpy(&cnt,d+8,4);
    uint32_t ver;std::memcpy(&ver,d+12,4);
    if(cnt==0||cnt>100000||ver!=1) return false;
    base=16+(size_t)256*cnt;
    return base<=n;
}

struct BrEntry { const char* name; const uint8_t* data; size_t len; };
static bool buildPatchedBRGeneric(const uint8_t* src,size_t n,const BrEntry* adds,size_t addCount,std::vector<uint8_t>& out){
    uint32_t cnt; size_t base;
    if(!brCountBase(src,n,cnt,base)) return false;
    struct Ent{ std::string name; const uint8_t* rec; const uint8_t* data; size_t len; };
    std::vector<Ent> ents; ents.reserve(cnt+addCount);
    for(uint32_t i=0;i<cnt;i++){
        const uint8_t* e=src+16+(size_t)256*i; unsigned nl=e[0];
        if(nl==0||nl>255) return false;
        uint32_t off,len;std::memcpy(&off,e+248,4);std::memcpy(&len,e+252,4);
        if((size_t)off>n-base || (size_t)len>n-base-off) return false;
        ents.push_back({std::string((const char*)e+1,nl),e,src+base+off,len});
    }
    for(size_t k=0;k<addCount;k++){
        bool present=false;
        for(const auto& e:ents) if(e.name==adds[k].name){present=true;break;}
        if(!present) ents.push_back({adds[k].name,nullptr,adds[k].data,adds[k].len});
    }
    std::sort(ents.begin(),ents.end(),[](const Ent&a,const Ent&b){return a.name<b.name;});
    size_t payload=0; for(const auto& e:ents) if(!e.rec) payload+=e.len;
    out.clear(); out.reserve(n+256*(ents.size()-cnt)+payload);
    out.insert(out.end(),src,src+8);
    uint32_t nc=cnt+(uint32_t)(ents.size()-cnt); const uint8_t* nb=(const uint8_t*)&nc;
    out.insert(out.end(),nb,nb+4); out.insert(out.end(),src+12,src+16);
    size_t cursor=n-base;
    for(const auto& e:ents){
        if(e.rec){ out.insert(out.end(),e.rec,e.rec+256); continue; }
        uint8_t rec[256]={0}; rec[0]=(uint8_t)e.name.size();
        std::memcpy(rec+1,e.name.data(),e.name.size());
        uint32_t off=(uint32_t)cursor,pl=(uint32_t)e.len;
        std::memcpy(rec+248,&off,4); std::memcpy(rec+252,&pl,4);
        out.insert(out.end(),rec,rec+256); cursor+=e.len;
    }
    out.insert(out.end(),src+base,src+n);
    for(const auto& e:ents) if(!e.rec) out.insert(out.end(),e.data,e.data+e.len);
    return true;
}

static bool insertContentsEntry(std::string& s,const char* entryName,const char* dir){
    std::string full=std::string(dir)+entryName;
    if(s.find(std::string("\"path\": \"")+full+std::string("\""))!=std::string::npos) return false;
    std::string pref=std::string("\"path\": \"")+dir;
    size_t p=0;
    while((p=s.find(pref,p))!=std::string::npos){
        size_t ns=p+pref.size(),ne=s.find('"',ns);
        if(ne==std::string::npos||ne<=ns) return false;
        std::string leaf=s.substr(ns,ne-ns);
        if(leaf>std::string(entryName)){
            size_t br=s.rfind('{',p); if(br==std::string::npos) return false;
            size_t ls=s.rfind('\n',br); ls=(ls==std::string::npos)?0:ls+1;
            std::string ins="        {\r\n            \"path\": \""+full+"\"\r\n        },\r\n";
            s.insert(ls,ins);
            return true;
        }
        p=ne;
    }
    size_t end=s.find_last_of(']');
    if(end==std::string::npos) return false;
    size_t close=s.find_last_of('}',end);
    if(close==std::string::npos||close>end) return false;
    std::string ins=",\r\n        {\r\n            \"path\": \""+full+"\"\r\n        }";
    s.insert(close+1,ins);
    return true;
}
static bool patchContentsFor(const std::vector<uint8_t>& src,std::vector<uint8_t>& out,const char* entryName,const char* dir){
    std::string s((const char*)src.data(),src.size());
    if(!insertContentsEntry(s,entryName,dir)) return false;
    out.assign(s.begin(),s.end()); return true;
}

static const char* kGraveBpJson =
    "{\"format_version\":\"1.26.50\",\"minecraft:block\":{\"description\":{"
    "\"identifier\":\"minecraft:gravestone\","
    "\"internal_vanilla_data\":{\"block_id\":7101,\"material\":\"solid\",\"requires_correct_tool_for_drops\":false},"
    "\"menu_category\":{\"category\":\"construction\",\"group\":\"minecraft:itemGroup.name.blocks\"}},"
    "\"components\":{"
    "\"minecraft:geometry\":{\"identifier\":\"minecraft:geometry.gravestone\"},"
    "\"minecraft:material_instances\":{"
    "\"block\":{\"texture\":\"cobblestone\",\"render_method\":\"opaque\"},"
    "\"dirtmat\":{\"texture\":\"dirt\",\"render_method\":\"opaque\"}},"
    "\"minecraft:collision_box\":[{\"origin\":[-8,0,-8],\"size\":[16,2,16]},{\"origin\":[-8,0,-7],\"size\":[16,15,2]}],"
    "\"minecraft:selection_box\":{\"origin\":[-8,0,-8],\"size\":[16,15,16]},"
    "\"minecraft:destructible_by_mining\":{\"seconds_to_destroy\":2.0},"
    "\"minecraft:destructible_by_explosion\":{\"explosion_resistance\":100000.0},"
    "\"minecraft:loot\":\"loot_tables/blocks/gravestone.json\","
    "\"minecraft:map_color\":\"#FFFFFF\","
    "\"minecraft:tags\":[\"minecraft:is_shovel_item_destructible\"]}}}";

static const char* kGraveGeoJson =
    "{\"format_version\":\"1.21.0\",\"minecraft:geometry\":[{"
    "\"description\":{\"identifier\":\"minecraft:geometry.gravestone\",\"texture_width\":16,\"texture_height\":16},"
    "\"bones\":[{\"name\":\"root\",\"cubes\":["
    "{\"origin\":[-7,1,-6],\"size\":[14,1,10],\"uv\":{\"east\":{\"uv\":[4,14],\"uv_size\":[10,1],\"material_instance\":\"dirtmat\"},\"south\":{\"uv\":[1,14],\"uv_size\":[14,1],\"material_instance\":\"dirtmat\"},\"west\":{\"uv\":[2,14],\"uv_size\":[10,1],\"material_instance\":\"dirtmat\"},\"up\":{\"uv\":[1,2],\"uv_size\":[14,10],\"material_instance\":\"dirtmat\"}}},"
    "{\"origin\":[-7,1,-7],\"size\":[14,11,1],\"uv\":{\"north\":{\"uv\":[1,4],\"uv_size\":[14,11],\"material_instance\":\"block\"},\"east\":{\"uv\":[14,4],\"uv_size\":[1,11],\"material_instance\":\"block\"},\"south\":{\"uv\":[1,4],\"uv_size\":[14,11],\"material_instance\":\"block\"},\"west\":{\"uv\":[1,4],\"uv_size\":[1,11],\"material_instance\":\"block\"},\"up\":{\"uv\":[1,1],\"uv_size\":[14,1],\"material_instance\":\"block\"}}},"
    "{\"origin\":[-6,12,-7],\"size\":[12,2,1],\"uv\":{\"north\":{\"uv\":[2,2],\"uv_size\":[12,2],\"material_instance\":\"block\"},\"east\":{\"uv\":[14,2],\"uv_size\":[1,2],\"material_instance\":\"block\"},\"south\":{\"uv\":[2,2],\"uv_size\":[12,2],\"material_instance\":\"block\"},\"west\":{\"uv\":[1,2],\"uv_size\":[1,2],\"material_instance\":\"block\"},\"up\":{\"uv\":[2,1],\"uv_size\":[12,1],\"material_instance\":\"block\"}}},"
    "{\"origin\":[-5,14,-7],\"size\":[10,1,1],\"uv\":{\"north\":{\"uv\":[3,1],\"uv_size\":[10,1],\"material_instance\":\"block\"},\"east\":{\"uv\":[14,1],\"uv_size\":[1,1],\"material_instance\":\"block\"},\"south\":{\"uv\":[3,1],\"uv_size\":[10,1],\"material_instance\":\"block\"},\"west\":{\"uv\":[1,1],\"uv_size\":[1,1],\"material_instance\":\"block\"},\"up\":{\"uv\":[3,1],\"uv_size\":[10,1],\"material_instance\":\"block\"}}},"
    "{\"origin\":[-8,0,-8],\"size\":[16,1,16],\"uv\":{\"north\":{\"uv\":[0,15],\"uv_size\":[16,1],\"material_instance\":\"dirtmat\"},\"east\":{\"uv\":[0,15],\"uv_size\":[16,1],\"material_instance\":\"dirtmat\"},\"south\":{\"uv\":[0,15],\"uv_size\":[16,1],\"material_instance\":\"dirtmat\"},\"west\":{\"uv\":[0,15],\"uv_size\":[16,1],\"material_instance\":\"dirtmat\"},\"up\":{\"uv\":[0,0],\"uv_size\":[16,16],\"material_instance\":\"dirtmat\"},\"down\":{\"uv\":[0,0],\"uv_size\":[16,16],\"material_instance\":\"dirtmat\"}}},"
    "{\"origin\":[-4,1,4],\"size\":[10,1,2],\"uv\":{\"east\":{\"uv\":[2,14],\"uv_size\":[2,1],\"material_instance\":\"dirtmat\"},\"south\":{\"uv\":[4,14],\"uv_size\":[10,1],\"material_instance\":\"dirtmat\"},\"west\":{\"uv\":[12,14],\"uv_size\":[2,1],\"material_instance\":\"dirtmat\"},\"up\":{\"uv\":[4,12],\"uv_size\":[10,2],\"material_instance\":\"dirtmat\"}}},"
    "{\"origin\":[-2,1,6],\"size\":[5,1,1],\"uv\":{\"east\":{\"uv\":[1,14],\"uv_size\":[1,1],\"material_instance\":\"dirtmat\"},\"south\":{\"uv\":[6,14],\"uv_size\":[5,1],\"material_instance\":\"dirtmat\"},\"west\":{\"uv\":[14,14],\"uv_size\":[1,1],\"material_instance\":\"dirtmat\"},\"up\":{\"uv\":[6,14],\"uv_size\":[5,1],\"material_instance\":\"dirtmat\"}}}"
    "]}]}]}";

static const char* kGraveLootJson =
    "{\"pools\":[{\"rolls\":1,\"conditions\":[{\"condition\":\"minecraft:silk_touch\"}],\"entries\":[{\"type\":\"item\",\"name\":\"minecraft:gravestone\"}]}]}";

static bool buildPatchedForPath(const std::string& path,const std::vector<uint8_t>& src,std::vector<uint8_t>& out){
    if(path.size()>=28 && path.compare(path.size()-28,28,"__brarchive/blocks.brarchive")==0 &&
       path.find("behavior_packs/")!=std::string::npos){
        BrEntry add={"gravestone.block.json",(const uint8_t*)kGraveBpJson,std::strlen(kGraveBpJson)};
        return buildPatchedBRGeneric(src.data(),src.size(),&add,1,out);
    }
    if(path.find("__brarchive/loot_tables/blocks.brarchive")!=std::string::npos){
        BrEntry add={"gravestone.json",(const uint8_t*)kGraveLootJson,std::strlen(kGraveLootJson)};
        return buildPatchedBRGeneric(src.data(),src.size(),&add,1,out);
    }
    if(path.find("__brarchive/models/blocks.brarchive")!=std::string::npos){
        BrEntry add={"gravestone.geo.json",(const uint8_t*)kGraveGeoJson,std::strlen(kGraveGeoJson)};
        return buildPatchedBRGeneric(src.data(),src.size(),&add,1,out);
    }
    if(path.find("__brarchive/textures.brarchive")!=std::string::npos){
        BrEntry adds[2]={
            {"items/gravestone.png",kGravestoneItemPng,kGravestoneItemPngLen},
            {"items/gravestone_obituary.png",kObituaryItemPng,kObituaryItemPngLen}};
        return buildPatchedBRGeneric(src.data(),src.size(),adds,2,out);
    }
    if(path.find("resource_packs/vanilla_1.26.50/contents.json")!=std::string::npos){
        std::vector<uint8_t> tmp;
        bool ok=patchContentsFor(src,tmp,"gravestone.geo.json","models/blocks/");
        out=ok?tmp:src;
        return ok;
    }
    if(path.find("behavior_packs/vanilla_1.26.50/contents.json")!=std::string::npos){
        bool ok=false; std::vector<uint8_t> acc=src,tmp;
        if(patchContentsFor(acc,tmp,"gravestone.block.json","blocks/")){acc=tmp;ok=true;}
        if(patchContentsFor(acc,tmp,"gravestone.json","loot_tables/blocks/")){acc=tmp;ok=true;}
        out=acc; return ok;
    }
    return false;
}
static const char* const kTargetArchives[]={
    "assets/behavior_packs/vanilla_1.26.50/__brarchive/blocks.brarchive",
    "assets/behavior_packs/vanilla_1.26.50/__brarchive/loot_tables/blocks.brarchive",
    "assets/behavior_packs/vanilla_1.26.50/contents.json",
    "assets/resource_packs/vanilla_1.26.50/__brarchive/models/blocks.brarchive",
    "assets/resource_packs/vanilla_1.26.50/contents.json",
    "assets/resource_packs/vanilla/__brarchive/textures.brarchive",
    "assets/resource_packs/vanilla_1.26.60/__brarchive/textures.brarchive",
    "assets/resource_packs/vanilla_1.21.90/__brarchive/textures.brarchive",
};
static void* reopenAsset(void* mgr,const char* path,int mode){
    return gOrigOpen?gOrigOpen(mgr,path,mode):nullptr;
}
static void* assetOpenDetour(void* mgr,const char* path,int mode){
    if(!path) return gOrigOpen?gOrigOpen(mgr,path,mode):nullptr;
    if(std::strstr(path,"texts/en_US.lang")){
        void* real=gOrigOpen?gOrigOpen(mgr,path,mode):nullptr;
        if(real && gOrigLen64 && gOrigRead){
            int64_t l64=gOrigLen64(real);
            if(l64>0 && l64<=(int64_t)32*1024*1024){
                std::vector<uint8_t> buf((size_t)l64);
                size_t tot=0;
                while(tot<(size_t)l64){ int got=gOrigRead(real,buf.data()+tot,(size_t)l64-tot); if(got<=0) break; tot+=(size_t)got; }
                if(gOrigClose) gOrigClose(real);
                if(tot==(size_t)l64){
                    std::string s((const char*)buf.data(),buf.size());
                    if(s.find("gravestone")==std::string::npos){
                        s+="\ntile.minecraft:gravestone.name=Gravestone\nitem.minecraft:gravestone.name=Gravestone\nblock.minecraft:gravestone=Gravestone\ntile.gravestone:gravestone.name=Gravestone\nitem.gravestone:gravestone.name=Gravestone\nitem.minecraft:gravestone_obituary.name=Obituary\ntile.minecraft:gravestone_obituary.name=Obituary\nitem.gravestone:gravestone_obituary.name=Obituary\n";
                        auto* owned=new std::vector<uint8_t>(s.begin(),s.end());
                        VirtualAsset* va=nullptr;
                        { std::lock_guard<std::mutex> lk(gVAMutex); va=new VirtualAsset{owned->data(),owned->size(),0,kVAMagic}; gVASet.insert(va); gVAActive.fetch_add(1,std::memory_order_release); }
                        return reinterpret_cast<void*>(va);
                    }
                    return reopenAsset(mgr,path,mode);
                }
                return reopenAsset(mgr,path,mode);
            }
        }
        return real;
    }
    std::string kpath;
    for(const char* t:kTargetArchives) if(std::strcmp(path,t)==0){ kpath=t; break; }
    if(kpath.empty()) return gOrigOpen?gOrigOpen(mgr,path,mode):nullptr;
    void* real=gOrigOpen?gOrigOpen(mgr,path,mode):nullptr;
    if(!real) return nullptr;
    if(!gOrigLen64||!gOrigRead){ return real; }
    int64_t l64=gOrigLen64(real);
    if(l64<=1024||l64>(int64_t)128*1024*1024){ if(gOrigClose) gOrigClose(real); return reopenAsset(mgr,path,mode); }
    int len=(int)l64;
    std::vector<uint8_t> buf((size_t)len);
    size_t total=0;
    while(total<(size_t)len){
        int got=gOrigRead(real,buf.data()+total,(size_t)len-total);
        if(got<=0) break;
        total+=(size_t)got;
    }
    if(gOrigClose) gOrigClose(real);
    if(total!=(size_t)len) return reopenAsset(mgr,path,mode);
    const std::vector<uint8_t>* patched=nullptr;
    {
        std::lock_guard<std::mutex> lk(gVAMutex);
        auto it=gPatchedCache.find(kpath);
        if(it!=gPatchedCache.end()) patched=it->second;
        else{
            auto* v=new std::vector<uint8_t>();
            if(buildPatchedForPath(kpath,buf,*v)){ gPatchedCache[kpath]=v; patched=v; }
            else delete v;
        }
    }
    if(!patched) return reopenAsset(mgr,path,mode);
    VirtualAsset* va=nullptr;
    {
        std::lock_guard<std::mutex> lk(gVAMutex);
        va=new VirtualAsset{patched->data(),patched->size(),0,kVAMagic};
        gVASet.insert(va); gVAActive.fetch_add(1,std::memory_order_release);
    }
    ;
    ;
    return reinterpret_cast<void*>(va);
}
static int assetReadDetour(void* a,void* buf,size_t cnt){
    VirtualAsset* v=asVA(a);
    if(!v) return gOrigRead?gOrigRead(a,buf,cnt):-1;
    size_t avail=v->size>v->pos?v->size-v->pos:0;
    size_t n=cnt<avail?cnt:avail;
    if(n) std::memcpy(buf,v->data+v->pos,n);
    v->pos+=n;
    return (int)n;
}
static int assetLenDetour(void* a){
    VirtualAsset* v=asVA(a);
    if(!v) return gOrigLen?gOrigLen(a):0;
    return (int)v->size;
}
static int64_t assetLen64Detour(void* a){
    VirtualAsset* v=asVA(a);
    if(!v) return gOrigLen64?gOrigLen64(a):0;
    return (int64_t)v->size;
}
static int64_t assetSeek64Detour(void* a,int64_t off,int whence){
    VirtualAsset* v=asVA(a);
    if(!v) return gOrigSeek64?gOrigSeek64(a,off,whence):-1;
    int64_t base=(whence==0)?0:((whence==1)?(int64_t)v->pos:(int64_t)v->size);
    int64_t np=base+off;
    if(np<0||np>(int64_t)v->size) return -1;
    v->pos=(size_t)np;
    return np;
}
static void assetCloseDetour(void* a){
    VirtualAsset* v=asVA(a);
    if(!v){ if(gOrigClose) gOrigClose(a); return; }
    { std::lock_guard<std::mutex> lk(gVAMutex); gVASet.erase(v); }
    gVAActive.fetch_sub(1,std::memory_order_release);
    delete v;
}

static int assetOpenFd64Detour(void* a,int64_t* outStart,int64_t* outLen){
    VirtualAsset* v=asVA(a);
    if(!v) return gOrigOpenFd64 ? gOrigOpenFd64(a,outStart,outLen) : -1;
    int fd=(int)syscall(__NR_memfd_create,"gravestone_asset",0);
    if(fd<0) return -1;
    size_t total=v->size; const uint8_t* p=v->data;
    while(total>0){
        ssize_t w=write(fd,p,total);
        if(w<0){ if(errno==EINTR) continue; close(fd); return -1; }
        if(w==0){ close(fd); return -1; }
        p+=w; total-=(size_t)w;
    }
    if(lseek(fd,0,SEEK_SET)<0){ close(fd); return -1; }
    if(outStart) *outStart=0;
    if(outLen) *outLen=(int64_t)v->size;
    return fd;
}

static bool spliceGraveBlocksEntry(std::string& s){
    if(s.find("\"white_concrete_stairs\"")==std::string::npos) return false;
    if(s.find("\"gravestone\":")!=std::string::npos) return false;
    size_t p=s.find('{'); if(p==std::string::npos) return false;
    s.insert(p+1,"\"gravestone\":{\"textures\":{\"up\":\"dirt\",\"down\":\"dirt\",\"side\":\"cobblestone\"},\"sound\":\"dirt\"},");
    return true;
}
static bool spliceItemTexture(std::string& s){
    if(s.find("atlas.items")==std::string::npos) return false;
    size_t p=s.find("\"texture_data\""); if(p==std::string::npos) return false;
    if(s.find("\"gravestone_obituary\"")!=std::string::npos) return false;
    size_t q=s.find('{',p); if(q==std::string::npos) return false;
    const char* entries=
        "\"gravestone\":{\"textures\":\"textures/items/gravestone\"},"
        "\"minecraft:gravestone\":{\"textures\":\"textures/items/gravestone\"},"
        "\"gravestone:gravestone\":{\"textures\":\"textures/items/gravestone\"},"
        "\"gravestone_obituary\":{\"textures\":\"textures/items/gravestone_obituary\"},"
        "\"obituary\":{\"textures\":\"textures/items/gravestone_obituary\"},"
        "\"minecraft:gravestone_obituary\":{\"textures\":\"textures/items/gravestone_obituary\"},"
        "\"gravestone:gravestone_obituary\":{\"textures\":\"textures/items/gravestone_obituary\"},";
    s.insert(q+1,entries);
    return true;
}
static bool spliceContentsItems(std::string& s){
    if(s.size()<700000) return false;
    if(s.find("\"content\"")==std::string::npos||s.find("\"path\"")==std::string::npos) return false;
    bool a=insertContentsEntry(s,"gravestone.png","textures/items/");
    bool b=insertContentsEntry(s,"gravestone_obituary.png","textures/items/");
    return a||b;
}
using ParseCStrFn  = bool(*)(void*,const char*,size_t,void*,bool);
static void resetRecipeModuleState();
using ParseStrFn   = bool(*)(void*,const std::string&,void*,bool);
static ParseCStrFn gOrigParseCStr=nullptr;
static ParseStrFn  gOrigParseStr=nullptr;
static bool parseCStrDetour(void* reader,const char* data,size_t len,void* value,bool strict){
    if(data && len>24 && len<33554432u){
        std::string buf(data,len);
        if(spliceGraveBlocksEntry(buf)){
            resetRecipeModuleState();
            return gOrigParseCStr ? gOrigParseCStr(reader,buf.data(),buf.size(),value,strict) : false;
        }
        if(spliceItemTexture(buf))
            return gOrigParseCStr ? gOrigParseCStr(reader,buf.data(),buf.size(),value,strict) : false;
        { std::string cbuf(data,len);
          if(spliceContentsItems(cbuf))
            return gOrigParseCStr ? gOrigParseCStr(reader,cbuf.data(),cbuf.size(),value,strict) : false; }
    }
    return gOrigParseCStr ? gOrigParseCStr(reader,data,len,value,strict) : false;
}
static bool parseStrDetour(void* reader,const std::string& data,void* value,bool strict){
    if(data.size()>24 && data.size()<33554432u){
        { std::string buf(data);
          if(spliceGraveBlocksEntry(buf)){
            resetRecipeModuleState();
            return gOrigParseStr ? gOrigParseStr(reader,buf,value,strict) : false; } }
        { std::string buf(data);
          if(spliceItemTexture(buf))
            return gOrigParseStr ? gOrigParseStr(reader,buf,value,strict) : false; }
        { std::string buf(data);
          if(spliceContentsItems(buf))
            return gOrigParseStr ? gOrigParseStr(reader,buf,value,strict) : false; }
    }
    return gOrigParseStr ? gOrigParseStr(reader,data,value,strict) : false;
}

extern "C" { void* gGetItemTarget=nullptr; void* gGetItemOut=nullptr; }
__attribute__((naked)) static void call_get_item_tramp(void*,int*,int*,const char*,size_t){
    asm volatile(
        "adr x8, gGetItemOut\n"
        "ldr x8, [x8]\n"
        "adr x9, gGetItemTarget\n"
        "ldr x9, [x9]\n"
        "br x9\n"
        :::"memory");
}
static void* gItemRegistry=nullptr;
static bool validItemPtr(void* item){
    if(!item || !gBase) return false;
    if(!ptrOk(item,8)) return false;
    uintptr_t vt=*(uintptr_t*)item;
    return vt>=gBase+kDataRelRoLo && vt<gBase+kDataRelRoHi;
}
struct WeakPtrRaw { void* counter; void* reserved; };
static void* registryGetItem(const char* name,int* outIdOut=nullptr){
    if(!gItemRegistry || !pRegisterItemWrapper) return nullptr;
    int outId=0, local=0; WeakPtrRaw wp{};
    gGetItemTarget=(void*)pRegisterItemWrapper;
    gGetItemOut=&wp;
    call_get_item_tramp(gItemRegistry,&outId,&local,name,std::strlen(name));
    void* item = wp.counter ? *(void**)wp.counter : nullptr;
    if(!validItemPtr(item)) item=nullptr;
    if(outIdOut) *outIdOut=outId;
    return item;
}
using AddLooseFn = void(*)(void*,void const*);
static CreativeInventory gCreative;
static AddLooseFn gOrigCreativeFn=nullptr;
static void* gCreativeHook=nullptr;

static bool buildStackForName(const char* name,int aux,int count,void* outInst){
    if(!outInst||!name||!pItemInstCtor) return false;
    
    
    {
        auto found=gCreative.findRegisteredItem(name);
        if(!found) return false;
    }
    void* regItem=registryGetItem(name);
    if(!regItem||!validItemPtr(regItem)) return false;
    std::memset(outInst,0,0x100);
    ((void(*)(void*,void*,int,int,void*))pItemInstCtor)(outInst,regItem,count,aux,nullptr);
    void* counter=*(void**)((char*)outInst+8);
    return *(void**)outInst==(void*)(gBase+kItemInstVtable) &&
           counter && *(void**)counter && validItemPtr(*(void**)counter) &&
           *(unsigned char*)((char*)outInst+35)==1;
}
static void* stackItemPtr(const void* stack){
    if(!stack || !ptrOk(stack,0x98)) return nullptr;
    void* counter=*(void**)((const char*)stack+8);
    if(!counter || !ptrOk(counter,8)) return nullptr;
    return *(void**)counter;
}
static bool stackEmpty(const void* stack){
    if(!stack || !ptrOk(stack,0x98)) return true;
    void** vt=*(void***)stack;
    if(!vt || !ptrOk(vt,7*8)) return true;
    using BoolFn=bool(*)(const void*);
    return !((BoolFn)vt[6])(stack);   
}
static void* copyStack(const void* src){
    if(!src || stackEmpty(src)) return nullptr;
    void* buf=calloc(1,0x100);
    if(!buf) return nullptr;
    ((void(*)(void*,const void*))pItemStackCopyCtor)(buf,src);
    return buf;
}
static void freeStack(void* buf){
    
    
    
    
    
    if(!buf) return;
    void** vt=*(void***)buf;
    if(vt && ptrOk(vt,16) && vt[0]){
        using DtorFn=void(*)(void*);
        ((DtorFn)vt[0])(buf);
    }
    free(buf);
}

static void* gGravePerm=nullptr;   
static void* gDirtPerm=nullptr;
static void* gAirPerm=nullptr;

static void* lookupBlockLegacy(const char* nm){
    if(!gItemRegistry) return nullptr;
    auto fr=gCreative.findRegisteredItem(nm);
    if(!fr) return nullptr;
    void* item=fr.value;
    if(!item || !ptrOk(item,0x150)) return nullptr;
    void* legacy=*(void**)((char*)item+0x148);
    return ptrOk(legacy,0x200)?legacy:nullptr;
}
static std::string blockNameOfPerm(const void* perm){
    if(!perm || !ptrOk(perm,0x70)) return {};
    void* legacy=*(void**)((const char*)perm+0x68);   
    if(!legacy || !ptrOk(legacy,0xd0+0x30)) return {};
    return cslToString((const char*)legacy+0xd0+8);   
}
static bool isGravePerm(const void* perm){
    if(!perm) return false;
    if(gGravePerm && perm==gGravePerm) return true;
    return blockNameOfPerm(perm)==kGraveBlockId;
}
static bool isReplaceableName(const std::string& nm){
    static const char* const kRep[]={
        "minecraft:air","minecraft:short_grass","minecraft:tall_grass","minecraft:double_grass",
        "minecraft:grass","minecraft:water","minecraft:lava","minecraft:dandelion","minecraft:poppy",
        "minecraft:blue_orchid","minecraft:allium","minecraft:azure_bluet","minecraft:oxeye_daisy",
        "minecraft:orange_tulip","minecraft:pink_tulip","minecraft:red_tulip","minecraft:white_tulip",
        "minecraft:sunflower","minecraft:lilac","minecraft:rose_bush","minecraft:peony",
        "minecraft:fern","minecraft:large_fern","minecraft:spruce_sapling","minecraft:birch_sapling",
        "minecraft:jungle_sapling","minecraft:acacia_sapling","minecraft:dark_oak_sapling",
        "minecraft:oak_sapling","minecraft:brown_mushroom","minecraft:red_mushroom",
        "minecraft:snow","minecraft:snow_layer","minecraft:vine","minecraft:dead_bush",
        "minecraft:fire","minecraft:soul_fire","minecraft:seagrass","minecraft:kelp",
        "minecraft:torchflower","minecraft:pink_petals","minecraft:wither_rose","minecraft:lily_of_the_valley",
        nullptr};
    for(int i=0;kRep[i];i++) if(nm==kRep[i]) return true;
    
    if(nm.find("vine")!=std::string::npos) return true;
    if(nm.find("_sapling")!=std::string::npos) return true;
    return false;
}
struct BlockPosI { int x,y,z; };
static void* bsGetBlock(void* bs,const BlockPosI& pos){
    if(!bs || !ptrOk(bs,8)) return nullptr;
    void** vt=*(void***)bs;
    if(!vt || !ptrOk(vt,3*8)) return nullptr;
    using Fn=void*(*)(void*,const void*);
    return ((Fn)vt[2])(bs,&pos);
}
static bool bsSetBlock(void* bs,const BlockPosI& pos,void* perm){
    if(!bs || !perm || !ptrOk(bs,8)) return false;
    void** vt=*(void***)bs;
    if(!vt || !ptrOk(vt,33*8)) return false;
    using Fn=bool(*)(void*,const void*,const void*,int,void*,void*);
    
    
    static thread_local unsigned char ctx[64];
    std::memset(ctx,0,sizeof(ctx));
    *(int*)(ctx+32)=57;
    ctx[36]=1;
    return ((Fn)vt[32])(bs,&pos,perm,2,nullptr,ctx);
}

static void* getDimensionOf(void* player){
    if(!player || !pGetDimension) return nullptr;
    return ((void*(*)(void*))pGetDimension)(player);
}
static void* blockSourceOf(void* player){
    if(!player || !pGetBlockSource) return nullptr;
    return ((void*(*)(void*))pGetBlockSource)(player);
}
static void* playerInvObjOf(void* player){
    
    if(!player || !ptrOk(player,0x5b0)) return nullptr;
    void* pinv=*(void**)((char*)player+0x5a8);
    if(!pinv || !ptrOk(pinv,0xc0)) return nullptr;
    void* inv=*(void**)((char*)pinv+0xb8);
    if(!inv || !ptrOk(inv,0x150)) return nullptr;
    return inv;
}
static int invMainCount(void* inv){
    if(!inv) return 0;
    void* b=*(void**)((char*)inv+0x140);
    void* e=*(void**)((char*)inv+0x148);
    if(!b || !e || (uintptr_t)e<(uintptr_t)b) return 0;
    uintptr_t bytes=(uintptr_t)e-(uintptr_t)b;
    if(bytes%0x98!=0) return 0;
    int n=(int)(bytes/0x98);
    return (n>=0 && n<=256)? n : 0;
}
static void* invMainSlot(void* inv,int slot){
    int n=invMainCount(inv);
    if(!inv || slot<0 || slot>=n) return nullptr;
    void* b=*(void**)((char*)inv+0x140);
    return (char*)b + (size_t)slot*0x98;
}
static bool setMainItem(void* inv,int slot,const void* stack){
    if(!inv || !stack) return false;
    void** vt=*(void***)inv;
    if(!vt || !ptrOk(vt,14*8)) return false;
    using Fn=void(*)(void*,int,const void*);
    ((Fn)vt[13])(inv,slot,stack);   
    return true;
}
static bool setEquippedSlot(void* player,int legacySlot,const void* stack){
    if(!player || !stack || !ptrOk(player,8)) return false;
    void** vt=*(void***)player;
    if(!vt || !ptrOk(vt,171*8)) return false;
    using Fn=bool(*)(void*,int,const void*);
    return ((Fn)vt[170])(player,legacySlot,stack);   
}
static bool actorDropAtPlayer(void* player,const void* stack){
    if(!player || !stack || !ptrOk(player,8)) return false;
    void** vt=*(void***)player;
    if(!vt || !ptrOk(vt,117*8)) return false;
    using Fn=bool(*)(void*,const void*,bool);
    return ((Fn)vt[116])(player,stack,true);   
}
static void* armorStackOf(void* player,int armorIdx){
    if(!player || !pGetArmor) return nullptr;
    void* s=((void*(*)(void*,int))pGetArmor)(player,armorIdx);
    return ptrOk(s,0x98)?s:nullptr;
}
static void* handsSlotPtr(void* player,int idx){
    
    if(!player || !ptrOk(player,0x898+0x150)) return nullptr;
    char* cont=(char*)player+0x898;
    void* b=*(void**)(cont+0x140);
    void* e=*(void**)(cont+0x148);
    if(!b || !e || (uintptr_t)e<(uintptr_t)b) return nullptr;
    int n=(int)(((uintptr_t)e-(uintptr_t)b)/0x98);
    if(idx<0||idx>=n||n>8) return nullptr;
    return (char*)b + (size_t)idx*0x98;
}
static const void* emptyStackPtr(){
    return (const void*)((uintptr_t)gBase + kEmptyItemRva);
}
static void chatClient(void* player,const std::string& msg){
    if(!player || !ptrOk(player,8)) return;
    void** vt=*(void***)player;
    if(!vt || !ptrOk(vt,202*8)) return;
    struct OptStr { unsigned char bytes[64]; };
    OptStr opt0{}; 
    OptStr opt1{}; 
    using Fn=void(*)(void*,const std::string*,const void*,const void*);
    ((Fn)vt[201])(player,&msg,&opt0,&opt1);   
}
static void sendInventoryToClient(void* player){
    
    
    
    
    
    if(!player || !ptrOk(player,8)) return;
    void** vt=*(void***)player;
    if(!vt || !ptrOk(vt,167*8)) return;
    using Fn=void(*)(void*,bool);
    ((Fn)vt[166])(player,true);
    ;
}
static std::string playerNameOf(void* player){
    
    if(!player || !ptrOk(player,0xb40+32)) return "Player";
    std::string s=cslToString((const char*)player+0xb40);
    if(s.empty()||s.size()>64) return "Player";
    for(unsigned char c: s) if(c<32||c>126) return "Player";
    return s;
}
static bool playerPosOf(void* player,BlockPosI& out){
    
    
    if(!player || !ptrOk(player,0x238)) return false;
    void* bic=*(void**)((char*)player+0x230);
    if(!bic || !ptrOk(bic,12)) return false;
    const float* p=(const float*)bic;
    out.x=(int)std::floor(p[0]); out.y=(int)std::floor(p[1]); out.z=(int)std::floor(p[2]);
    return true;
}
static bool isSneakingPlayer(void* player){
    
    
    
    
    
    
    if(!player || !pActorGetFlag || !ptrOk(player,0x10)) return false;
    using GetFlagFn=bool(*)(void*,int);
    return ((GetFlagFn)pActorGetFlag)(player,1);
}

static bool isServerPlayerObj(void* player){
    if(!player || !gServerPlayerVptr || !ptrOk(player,8)) return false;
    return *(void**)player==gServerPlayerVptr;
}
static std::string fmtDate(int64_t ts){
    if(ts<=0) return {};
    std::time_t t=(std::time_t)ts;
    std::tm tmv{};
    localtime_r(&t,&tmv);
    char b[32];
    if(std::strftime(b,sizeof(b),"%Y/%m/%d %H:%M:%S",&tmv)==0) return {};
    return b;
}

struct DeathRecord {
    BlockPosI pos{}; int64_t ts=0; int idx=0; std::string name;
    void* dimPtr=nullptr;   
    void* mainStacks[36]{}; bool hasMain[36]{};
    void* armorStacks[4]{}; bool hasArmor[4]{};
    void* offStack=nullptr; bool hasOff=false;
    ~DeathRecord(){
        for(int i=0;i<36;i++) if(hasMain[i]) freeStack(mainStacks[i]);
        for(int i=0;i<4;i++) if(hasArmor[i]) freeStack(armorStacks[i]);
        if(hasOff) freeStack(offStack);
    }
};
static std::recursive_mutex gDeathMutex;   
static std::map<std::tuple<int,int,int>,DeathRecord*> gGraves;
static std::map<int,DeathRecord*> gByIdx;
static std::map<void*,std::string> gPendingChat;
static int gNextIdx=1;
static void flushPendingChat(void* player){
    if(!player) return;
    std::string msg;
    {
        std::lock_guard<std::recursive_mutex> lk(gDeathMutex);
        auto it=gPendingChat.find(player);
        if(it==gPendingChat.end()) return;
        msg=it->second;
        gPendingChat.erase(it);
    }
    chatClient(player,msg);
    ;
}

static const char* kDeathsFile="/data/data/org.levimc.launcher/files/gravestone_deaths.txt";
static std::string stackFullName(const void* stack){
    void* item=stackItemPtr(stack);
    if(!item) return {};
    auto& bind=gCreative.bindings();
    if(bind.itemGetFullItemName){
        const std::string& n=bind.itemGetFullItemName(item);
        return std::string(n);
    }
    return {};
}
static void saveDeathsLocked(){
    auto writeTo=[&](const char* p)->bool{
        FILE* f=std::fopen(p,"w");
        if(!f) return false;
        std::fprintf(f,"V1\nN %d\n",gNextIdx);
        for(auto& kv:gGraves){
            DeathRecord* r=kv.second;
            std::fprintf(f,"G %d %d %d %lld %d %zu %s\n",r->pos.x,r->pos.y,r->pos.z,
                         (long long)r->ts,r->idx,r->name.size(),r->name.c_str());
            auto dump=[&](int kind,int slot,void* st){
                if(!st) return;
                std::string nm=stackFullName(st);
                int cnt=*(unsigned char*)((char*)st+34);
                int aux=*(short*)((char*)st+32);
                std::fprintf(f,"S %d %d %d %d %s\n",kind,slot,cnt,aux,nm.c_str());
            };
            for(int i=0;i<36;i++) if(r->hasMain[i]) dump(0,i,r->mainStacks[i]);
            for(int i=0;i<4;i++) if(r->hasArmor[i]) dump(1,i,r->armorStacks[i]);
            if(r->hasOff) dump(2,0,r->offStack);
        }
        std::fclose(f);
        return true;
    };
    writeTo(kDeathsFile);
}
static bool gPersistLoaded=false;
static void loadPersistedLocked(){
    if(gPersistLoaded) return;
    gPersistLoaded=true;
    FILE* f=std::fopen(kDeathsFile,"r");
    if(!f) return;
    char line[1024];
    DeathRecord* cur=nullptr;
    auto flushStash=[&](int kind,int slot,int cnt,int aux,const char* itemName){
        if(!cur || !itemName) return;
        void* buf=calloc(1,0x100);
        if(!buf) return;
        if(!buildStackForName(itemName,aux,cnt,buf)){ free(buf); return; }
        if(kind==0 && slot>=0 && slot<36){ cur->mainStacks[slot]=buf; cur->hasMain[slot]=true; }
        else if(kind==1 && slot>=0 && slot<4){ cur->armorStacks[slot]=buf; cur->hasArmor[slot]=true; }
        else if(kind==2){ cur->offStack=buf; cur->hasOff=true; }
        else free(buf);
    };
    while(std::fgets(line,sizeof(line),f)){
        if(line[0]=='N'){
            int n=0; if(std::sscanf(line,"N %d",&n)==1 && n>0) gNextIdx=n;
        }else if(line[0]=='G'){
            int x,y,z,idx; long long ts; size_t nl;
            char* p=line+1;
            auto nextInt=[&](long long& v)->bool{
                char* e=nullptr; v=std::strtoll(p,&e,10); if(e==p) return false; p=e; return true;
            };
            long long v[4];
            if(!nextInt(v[0])||!nextInt(v[1])||!nextInt(v[2])||!nextInt(v[3])){cur=nullptr;continue;}
            x=(int)v[0]; y=(int)v[1]; z=(int)v[2]; ts=v[3];
            long long vi,vn;
            if(!nextInt(vi)||!nextInt(vn)){cur=nullptr;continue;}
            idx=(int)vi;
            while(*p==' ') p++;
            cur=new DeathRecord();
            cur->pos={x,y,z}; cur->ts=ts; cur->idx=idx;
            cur->name.assign(p,(size_t)vn);
            while(!cur->name.empty() && (cur->name.back()=='\n'||cur->name.back()=='\r')) cur->name.pop_back();
            gGraves[{x,y,z}]=cur;
            gByIdx[idx]=cur;
            if(idx>=gNextIdx) gNextIdx=idx+1;
        }else if(line[0]=='S'){
            int kind,slot,cnt,aux; char nm[256]={0};
            if(std::sscanf(line,"S %d %d %d %d %255s",&kind,&slot,&cnt,&aux,nm)==5)
                flushStash(kind,slot,cnt,aux,nm);
        }
    }
    std::fclose(f);
}

typedef bool (*RecipeWrapperFn)(void*,void*,void*,void*,void*,void*,int,void*,uint64_t,uint64_t,uint64_t);
static RecipeWrapperFn gOrigRecipeWrapper=nullptr;
static void* gRecipeHook=nullptr;
static void* gLastRecipeMgr=nullptr;
static void* gCapturedRecipeMgr=nullptr;
static uint64_t gCapturedRecipeStack1=0;
static std::atomic<bool> gRecipeFastForward{false};
static uint8_t gCraftingTagStorage[8*0x30];
static void* gCraftingTagsVec[3]={nullptr,nullptr,nullptr};
static void* gCraftingTagsOwned[1]={nullptr};
static uint8_t gOurUnlockRequirement[64] __attribute__((aligned(8)))={0};
static bool initOurUnlockRequirement(){
    if(*(uint32_t*)gOurUnlockRequirement!=1 || gOurUnlockRequirement[32]!=1){
        std::memset(gOurUnlockRequirement,0,sizeof(gOurUnlockRequirement));
        *(uint32_t*)gOurUnlockRequirement=1;
        gOurUnlockRequirement[32]=1;
    }
    return true;
}
static void makeFakeX7(uint8_t out[48],void** fakeVtableOut){
    std::memset(out,0,48);
    static void* fakeVtable[8]={nullptr,nullptr,nullptr,
        (void*)&fakeReqInvokeStub,(void*)&fakeReqNoopStub,(void*)&fakeReqNoopStub,nullptr,nullptr};
    *(void**)out=(void*)fakeVtable;
    *(void**)(out+32)=(void*)out;
    if(fakeVtableOut) *fakeVtableOut=fakeVtable;
}
static void* gRegisteredRecipeMgr[8]={nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr};
static int gRegisteredRecipeMgrCount=0;
static bool isRecipeMgrRegistered(void* mgr){
    for(int i=0;i<gRegisteredRecipeMgrCount && i<8;i++) if(gRegisteredRecipeMgr[i]==mgr) return true;
    return false;
}
static void markRecipeMgrRegistered(void* mgr){
    if(isRecipeMgrRegistered(mgr)||gRegisteredRecipeMgrCount>=8) return;
    gRegisteredRecipeMgr[gRegisteredRecipeMgrCount++]=mgr;
}
static bool gRecipeDoneThisWorld=false;
static const char* recipeIdPtrC(void* recipe,size_t* lenOut){
    const unsigned char* s=(const unsigned char*)((char*)recipe+8);
    if(!ptrOk(s,24)) return nullptr;
    unsigned char flag=s[0];
    if(flag&1){ if(lenOut) *lenOut=*(const size_t*)(s+16); return *(const char**)(s+8); }
    if(lenOut) *lenOut=flag>>1;
    return (const char*)s+1;
}
static void* findOurRecipe(void* recipes){
    if(!recipes || !ptrOk(recipes,0xa8)) return nullptr;
    collectReadableMem();
    auto match=[&](void* p)->bool{
        if(!p || !ptrOk(p,0x60)) return false;
        size_t len=0; const char* id=recipeIdPtrC(p,&len);
        if(!id || len<9 || len>256 || !ptrOk(id,len)) return false;
        return len==std::strlen(kGraveBlockId) && std::memcmp(id,kGraveBlockId,len)==0;
    };
    uintptr_t b=*(uintptr_t*)((char*)recipes+0x98), e=*(uintptr_t*)((char*)recipes+0xa0);
    if(b && e>b && (e-b)<=0x100000 && (e-b)%8==0 && ptrOk((void*)b,e-b))
        for(uintptr_t q=b;q+8<=e;q+=8){ void* r=*(void**)q; if(match(r)) return r; }
    for(int which=0;which<2;which++){
        uintptr_t buckets=*(uintptr_t*)((char*)recipes+(which?0x70:0x48));
        uint64_t count=*(uint64_t*)((char*)recipes+(which?0x78:0x50));
        if(!buckets || !count || count>0x100000 || !ptrOk((void*)buckets,(size_t)count*8)) continue;
        for(uint64_t i=0;i<count;i++){
            uintptr_t sent=*(uintptr_t*)(buckets+i*8);
            if(!sent || !ptrOk((void*)sent,0x20)) continue;
            uintptr_t node=*(uintptr_t*)sent; int guard=0;
            while(node && ptrOk((void*)node,0x20) && guard++<4096){
                if(match(*(void**)(node+0x18))) return *(void**)(node+0x18);
                node=*(uintptr_t*)node;
            }
        }
    }
    return nullptr;
}
static void repairRecipeNetId(void* recipes){
    void* ours=findOurRecipe(recipes);
    if(!ours) return;
    unsigned nid=*(unsigned*)((char*)ours+0x3c);
    if(nid==0){
        using NextIdFn=void(*)(unsigned*);
        ((NextIdFn)pNetIdNext)(&nid);
        if(nid==0) nid=2;
        *(unsigned*)((char*)ours+0x3c)=nid;
        using AddRecipeFn=void(*)(void*,void*,void**);
        void* rp=ours;
        ((AddRecipeFn)pAddRecipe)(recipes,&nid,&rp);
    }
}

static bool applyGraveRecipe(void* mgr,void* liveX5,void* liveX7,uint64_t s1){
    if(!gOrigRecipeWrapper||!liveX7) return false;
    using CslStringInitFnT=void(*)(void*,const char*,size_t);
    CslStringInitFnT init=(CslStringInitFnT)pStringInit;
    if(!init) return false;
    void* resultSrc=calloc(1,0x100);
    void* pat=calloc(3,24);
    void* keys=calloc(16,48);
    if(!resultSrc||!pat||!keys){ free(resultSrc);free(pat);free(keys); return false; }
    bool ok=false;
    if(!buildStackForName(kGraveBlockId,0,1,resultSrc)) goto cleanup;
    init((char*)pat+0,"C",1); init((char*)pat+24,"C",1); init((char*)pat+48,"DDD",3);
    {
        void* ingC=registryGetItem("minecraft:cobblestone");
        void* ingD=registryGetItem("minecraft:dirt");
        if(!validItemPtr(ingC)||!validItemPtr(ingD)){
            ;
            goto cleanup;
        }
        *(void**)keys=ingC;
        *(void**)((char*)keys+48)=ingD;
        ((volatile unsigned char*)keys)[40]='C';
        ((volatile unsigned char*)keys)[48+40]='D';
    }
    {
        void* patVec[3]={pat,(char*)pat+72,(char*)pat+72};
        void* keyVec[3]={keys,(char*)keys+96,(char*)keys+96};
        std::string recIdStr(kGraveBlockId);
        alignas(16) unsigned char recHs[0x30]{};
        localHashedCtor70(recHs,recIdStr);
        void* recId=localHashedGetStr70(recHs);
        initOurUnlockRequirement();
        ok=gOrigRecipeWrapper(mgr,recId,resultSrc,(void*)patVec,(void*)keyVec,liveX5,9,liveX7,
                              (uint64_t)(uintptr_t)gOurUnlockRequirement,s1,1);
    }
    if(ok) repairRecipeNetId(mgr);
cleanup:
    free(resultSrc); free(pat); free(keys);
    return ok;
}
static bool registerGraveRecipe(void* mgr,void* liveX5,void* liveX7,uint64_t s1){
    if(!mgr || gRecipeDoneThisWorld) return false;
    bool ctOk = gCraftingTagsOwned[0] && gCraftingTagsVec[0] && gCraftingTagsVec[1] > gCraftingTagsVec[0];
    if(!ctOk) return false;
    if(applyGraveRecipe(mgr,liveX5,liveX7,s1)){
        markRecipeMgrRegistered(mgr);
        gRecipeDoneThisWorld=true;
        ;
        return true;
    }
    return false;
}
static void resetRecipeModuleState(){
    gItemRegistry=nullptr;
    gLastRecipeMgr=nullptr;
    gCapturedRecipeMgr=nullptr;
    gRecipeDoneThisWorld=false;
    gRecipeFastForward.store(false,std::memory_order_release);
    gRegisteredRecipeMgrCount=0;
    for(int i=0;i<8;i++) gRegisteredRecipeMgr[i]=nullptr;
    gCraftingTagsOwned[0]=nullptr; gCraftingTagsVec[0]=gCraftingTagsVec[1]=gCraftingTagsVec[2]=nullptr;
    gCreative.reset();
}
static bool recipeWrapperDetour(void* x0,void* x1,void* x2,void* x3,void* x4,void* x5,
                                int w6,void* x7,uint64_t stack0,uint64_t stack1,uint64_t stack2){
    if(x0 && x0!=gLastRecipeMgr){
        gLastRecipeMgr=x0;
        gRecipeDoneThisWorld=false;
        gRecipeFastForward.store(false,std::memory_order_release);
        gRegisteredRecipeMgrCount=0;
        for(int i=0;i<8;i++) gRegisteredRecipeMgr[i]=nullptr;
        gCraftingTagsOwned[0]=nullptr; gCraftingTagsVec[0]=gCraftingTagsVec[1]=gCraftingTagsVec[2]=nullptr;
    }
    if(x0){ gCapturedRecipeMgr=x0; gCapturedRecipeStack1=stack1; }
    if(gRecipeFastForward.load(std::memory_order_relaxed)){
        return gOrigRecipeWrapper?gOrigRecipeWrapper(x0,x1,x2,x3,x4,x5,w6,x7,stack0,stack1,stack2):false;
    }
    
    if(x5 && !gCraftingTagsOwned[0] && pTagCopy){
        uint8_t* cb=(uint8_t*)*(void**)x5;
        uint8_t* ce=(uint8_t*)*(void**)((char*)x5+8);
        size_t nbytes=(ce&&cb&&(uintptr_t)ce>(uintptr_t)cb)?(size_t)(ce-cb):0;
        const size_t tagStride=0x30;
        if(cb && ce && ce>cb && nbytes>=tagStride && nbytes<=tagStride*8 && (nbytes%tagStride)==0){
            collectReadableMem();
            if(readableMem((uintptr_t)cb,nbytes)){
                using TagCopyFn=void(*)(void*,const void*);
                TagCopyFn tagCopy=(TagCopyFn)pTagCopy;
                int ntags=(int)(nbytes/tagStride);
                for(int i=0;i<ntags;i++)
                    tagCopy(gCraftingTagStorage+(size_t)i*tagStride, cb+(size_t)i*tagStride);
                gCraftingTagsVec[0]=gCraftingTagStorage;
                gCraftingTagsVec[1]=gCraftingTagStorage+(size_t)ntags*tagStride;
                gCraftingTagsVec[2]=gCraftingTagsVec[1];
                gCraftingTagsOwned[0]=gCraftingTagsVec;
            }
        }
    }
    alignas(16) uint8_t fakeX7[48]={0};
    makeFakeX7(fakeX7,nullptr);
    bool r=gOrigRecipeWrapper ? gOrigRecipeWrapper(x0,x1,x2,x3,x4,x5,w6,x7,stack0,stack1,stack2) : false;
    if(!isRecipeMgrRegistered(x0)){
        if(registerGraveRecipe(x0,x5,(void*)fakeX7,stack1))
            gRecipeFastForward.store(true,std::memory_order_release);
    }
    return r;
}

static void* gObituaryItem=nullptr;
static void* gObituaryCb=nullptr;
static void* gPaperItem=nullptr;
static bool registerObituaryItem(void* itemReg){
    if(!itemReg || !pItemCtor) return false;
    if(!gObituaryItem){
        void* existing=registryGetItem(kObituaryId);
        if(existing && validItemPtr(existing)){
            gObituaryItem=existing;
        }else{
            void* mem=calloc(1,0x300);
            if(!mem) return false;
            std::string nm("gravestone_obituary");
            ((void(*)(void*,const std::string*,short))pItemCtor)(mem,&nm,(short)kObituaryNumericId);
            if(pSetCreativeCategory) ((void(*)(void*,uint8_t))pSetCreativeCategory)(mem,4);
            void* cb=malloc(0x10);
            if(!cb){ free(mem); return false; }
            std::memset(cb,0,0x10);
            *(void**)cb=mem; *(volatile int*)((char*)cb+8)=0x10000000; *(volatile int*)((char*)cb+12)=0;
            gObituaryCb=cb;
            gObituaryItem=mem;
        }
    }
    if(gObituaryCb){
        void* existing=registryGetItem(kObituaryId);
        if(!(existing && validItemPtr(existing))){
            auto* begin=*(std::byte**)((char*)itemReg+0x38);
            auto* end=*(std::byte**)((char*)itemReg+0x40);
            auto* cap=*(std::byte**)((char*)itemReg+0x48);
            if(cap && end>=begin && end<cap && (cap-end)<0x100000 && ((end-begin)%8)==0){
                *(void**)end=gObituaryCb; *(std::byte**)((char*)itemReg+0x40)=end+8;
            }
        }
    }
    {
        void* paperItem=nullptr;
        auto pf=gCreative.findRegisteredItem("minecraft:paper");
        if(pf) paperItem=pf.value;
        gPaperItem=paperItem;
    }
    return true;
}


static DeathRecord* takeSnapshot(void* player){
    DeathRecord* r=new DeathRecord();
    r->ts=(int64_t)std::time(nullptr);
    r->name=playerNameOf(player);
    void* inv=playerInvObjOf(player);
    int n=invMainCount(inv);
    ;
    for(int i=0;i<n && i<36;i++){
        void* st=invMainSlot(inv,i);
        if(st && !stackEmpty(st))
            ;
    }
    for(int i=0;i<36 && i<n;i++){
        void* st=invMainSlot(inv,i);
        if(st && !stackEmpty(st)){ r->mainStacks[i]=copyStack(st); if(r->mainStacks[i]) r->hasMain[i]=true; }
    }
    for(int i=0;i<4;i++){
        void* st=armorStackOf(player,i);
        if(st && !stackEmpty(st)){ r->armorStacks[i]=copyStack(st); if(r->armorStacks[i]) r->hasArmor[i]=true; }
    }
    void* off=handsSlotPtr(player,1);
    if(off && !stackEmpty(off)){ r->offStack=copyStack(off); if(r->offStack) r->hasOff=true; }
    return r;
}
static void clearPlayerInventory(void* player){
    void* inv=playerInvObjOf(player);
    const void* empty=emptyStackPtr();
    if(inv){
        int n=invMainCount(inv);
        for(int i=0;i<n;i++) setMainItem(inv,i,empty);
    }
    
    for(int s=0;s<=5;s++) setEquippedSlot(player,s,empty);
}
static void restoreSnapshot(void* player,DeathRecord* r){
    void* inv=playerInvObjOf(player);
    if(inv) for(int i=0;i<36;i++) if(r->hasMain[i]){ setMainItem(inv,i,r->mainStacks[i]); r->hasMain[i]=false; }
    for(int i=0;i<4;i++) if(r->hasArmor[i]){ setEquippedSlot(player,2+i,r->armorStacks[i]); r->hasArmor[i]=false; }
    if(r->hasOff){ setEquippedSlot(player,1,r->offStack); r->hasOff=false; }
}
static bool placeGrave(void* player,BlockPosI deathPos,BlockPosI& outPos){
    void* bs=blockSourceOf(player);
    ;
    if(!bs) return false;
    
    
    
    ;
    if(!gGravePerm) return false;
    BlockPosI pos=deathPos;
    for(int step=0;step<16;step++,pos.y++){
        void* blk=bsGetBlock(bs,pos);
        std::string nm=blockNameOfPerm(blk);
        if(step<10) ;
        if(!blk || nm.empty() || isReplaceableName(nm)){
            
            
            for(int d=0;d<16;d++){
                BlockPosI b{pos.x,pos.y-1,pos.z};
                std::string bn2=blockNameOfPerm(bsGetBlock(bs,b));
                if(bn2=="minecraft:air" || bn2.empty()) pos.y--;
                else break;
            }
            ;
            if(bsSetBlock(bs,pos,gGravePerm)){
                void* vb=bsGetBlock(bs,pos);
                ;
                outPos=pos;
                BlockPosI below{pos.x,pos.y-1,pos.z};
                void* bb=bsGetBlock(bs,below);
                std::string bn=blockNameOfPerm(bb);
                
                if(gDirtPerm && bb && !bn.empty() && bn!="minecraft:air" && isReplaceableName(bn))
                    bsSetBlock(bs,below,gDirtPerm);
                return true;
            }
            return false;
        }
    }
    
    
    ;
    if(bsSetBlock(bs,deathPos,gGravePerm)){ outPos=deathPos; return true; }
    return false;
}
static void giveObituary(void* player,DeathRecord* r){
    ;
    void* inv=playerInvObjOf(player);
    
    
    
    void* buf=calloc(1,0x100);
    if(!buf) return;
    if(gPaperItem && gObituaryCb && pItemInstCtor){
        ((void(*)(void*,void*,int,int,void*))pItemInstCtor)(buf,gPaperItem,1,0,nullptr);
        if(gObituaryCb) *(void**)((char*)buf+8)=gObituaryCb;
        ;
    }else if(!buildStackForName(kObituaryId,0,1,buf)){
        ; free(buf); return;
    }
    ;
    *(short*)((char*)buf+0x20)=(short)r->idx;   
    bool placed=false;
    if(inv){
        int n=invMainCount(inv);
        for(int i=0;i<n;i++){
            void* st=invMainSlot(inv,i);
            if(st && stackEmpty(st)){ setMainItem(inv,i,buf); placed=true; break; }
        }
    }
    ;
    if(!placed) actorDropAtPlayer(player,buf);
    ;
    {
        
        
        
        char b[128];
        std::snprintf(b,sizeof(b),"Grave at (%d, %d, %d) contains your items",r->pos.x,r->pos.y,r->pos.z);
        std::lock_guard<std::recursive_mutex> lk(gDeathMutex);
        gPendingChat[player]=b;
        ;
    }
    
    
    
}
static int returnItemsToPlayer(void* player,DeathRecord* r){
    
    
    void* inv=playerInvObjOf(player);
    std::vector<void*> overflow;
    int restored=0;
    if(inv){
        int n=invMainCount(inv);
        auto sameItem=[&](const void* a,const void* b)->bool{
            return stackFullName(a)==stackFullName(b)
                && *(const short*)((const char*)a+32)==*(const short*)((const char*)b+32);
        };
        for(int i=0;i<36;i++){
            if(!r->hasMain[i]) continue;
            void* st=r->mainStacks[i];
            int remaining=(int)*(const unsigned char*)((const char*)st+34);
            if(remaining<=0) remaining=1;
            void* cur=(i<n)?invMainSlot(inv,i):nullptr;
            if(cur && stackEmpty(cur)){
                setMainItem(inv,i,st);
                remaining=0;
            }else{
                for(int j=0;j<n && remaining>0;j++){
                    void* cj=invMainSlot(inv,j);
                    if(!cj || stackEmpty(cj) || !sameItem(cj,st)) continue;
                    int curCnt=(int)*(const unsigned char*)((const char*)cj+34);
                    if(curCnt>=64) continue;
                    int add=remaining<(64-curCnt)?remaining:(64-curCnt);
                    void* nc=copyStack(cj);
                    if(nc){ *(unsigned char*)((char*)nc+34)=(unsigned char)(curCnt+add); setMainItem(inv,j,nc); remaining-=add; }
                }
                if(remaining>0){
                    for(int j=0;j<n;j++){
                        void* cj=invMainSlot(inv,j);
                        if(cj && stackEmpty(cj)){
                            if(remaining==*(const unsigned char*)((const char*)st+34)){
                                setMainItem(inv,j,st);
                            }else{
                                void* part=copyStack(st);
                                if(part){ *(unsigned char*)((char*)part+34)=(unsigned char)remaining; setMainItem(inv,j,part); }
                            }
                            remaining=0;
                            break;
                        }
                    }
                }
                if(remaining>0){
                    void* part=copyStack(st);
                    if(part){ *(unsigned char*)((char*)part+34)=(unsigned char)remaining; overflow.push_back(part); }
                }
            }
            if(remaining==0) restored++;
            r->hasMain[i]=false;
        }
    }
    for(int i=0;i<4;i++){
        if(!r->hasArmor[i]) continue;
        void* st=r->armorStacks[i];
        void* cur=armorStackOf(player,i);
        if(cur && !stackEmpty(cur)){
            bool samePiece = stackFullName(cur)==stackFullName(st)
                && *(const unsigned char*)((const char*)cur+34)==*(const unsigned char*)((const char*)st+34)
                && *(const short*)((const char*)cur+32)==*(const short*)((const char*)st+32);
            if(!samePiece){ void* c=copyStack(cur); if(c) overflow.push_back(c); }
        }
        setEquippedSlot(player,2+i,st);   
        r->hasArmor[i]=false; restored++;
        ;
    }
    if(r->hasOff){
        void* st=r->offStack;
        void* cur=handsSlotPtr(player,1);
        if(cur && !stackEmpty(cur)){
            bool samePiece = stackFullName(cur)==stackFullName(st)
                && *(const unsigned char*)((const char*)cur+34)==*(const unsigned char*)((const char*)st+34)
                && *(const short*)((const char*)cur+32)==*(const short*)((const char*)st+32);
            if(!samePiece){ void* c=copyStack(cur); if(c) overflow.push_back(c); }
        }
        setEquippedSlot(player,1,st);   
        r->hasOff=false; restored++;
        ;
    }
    int dropped=0;
    for(void* st:overflow){
        bool ok=actorDropAtPlayer(player,st);   
        if(ok) dropped++;
        ;
    }   
    ;
    return restored+dropped;
}
static int countStacks(DeathRecord* r){
    int n=0;
    for(int i=0;i<36;i++) if(r->hasMain[i]) n++;
    for(int i=0;i<4;i++) if(r->hasArmor[i]) n++;
    if(r->hasOff) n++;
    return n;
}

static thread_local bool tSuppressDrops=false;
static thread_local bool tDropAttempted=false;
using DropEquipSrcFn=void(*)(void*,void*);
using DropEquipFn=void(*)(void*);
static DropEquipSrcFn gOrigDropEquipSrc=nullptr;
static DropEquipFn gOrigDropEquipNoArg=nullptr;
static void* gDropEquipSrcHook=nullptr;
static void* gDropEquipNoArgHook=nullptr;
static void dropEquipSrcDetour(void* player,void* source){
    if(tSuppressDrops){ tDropAttempted=true; return; }
    if(gOrigDropEquipSrc) gOrigDropEquipSrc(player,source);
}
static void dropEquipNoArgDetour(void* player){
    if(tSuppressDrops){ tDropAttempted=true; return; }
    if(gOrigDropEquipNoArg) gOrigDropEquipNoArg(player);
}
using EquipDropFn=void(*)(void*);
static EquipDropFn gOrigEquipDropper=nullptr;
static void* gEquipDropperHook=nullptr;
static void equipDropperDetour(void* player){
    if(tSuppressDrops){ tDropAttempted=true; return; }
    if(gOrigEquipDropper) gOrigEquipDropper(player);
}
using Slot165LoopFn=void(*)(void*);
static Slot165LoopFn gOrigSlot165Loop=nullptr;
static void* gSlot165LoopHook=nullptr;
static void slot165LoopDetour(void* pinv){
    if(tSuppressDrops){ tDropAttempted=true; return; }
    if(gOrigSlot165Loop) gOrigSlot165Loop(pinv);
}
using SpawnDropFn=void*(*)(void*,void*,float,float,float);
static SpawnDropFn gOrigSpawnDropHelper=nullptr;
static void* gSpawnDropHelperHook=nullptr;
static void* spawnDropHelperDetour(void* a0,void* a1,float f0,float f1,float f2){
    if(tSuppressDrops){ tDropAttempted=true; return nullptr; }
    return gOrigSpawnDropHelper?gOrigSpawnDropHelper(a0,a1,f0,f1,f2):nullptr;
}
using DropAllInvFn=void(*)(void*,int);
static DropAllInvFn gOrigDropAllInv=nullptr;
static void* gDropAllInvHook=nullptr;
static void dropAllInvDetour(void* pinv,int randomly){
    if(tSuppressDrops){ tDropAttempted=true; return; }
    if(gOrigDropAllInv) gOrigDropAllInv(pinv,randomly);
}
using PlayerDropFn2=bool(*)(void*,const void*,bool);
static PlayerDropFn2 gOrigPlayerDrop=nullptr;
static void* gPlayerDropHook=nullptr;
static bool playerDropDetour(void* player,const void* stack,bool randomly){
    if(tSuppressDrops){ tDropAttempted=true; return false; }
    return gOrigPlayerDrop?gOrigPlayerDrop(player,stack,randomly):false;
}

using DieFn=void(*)(void*,void*);
static DieFn gOrigServerDie=nullptr;
static void* gServerDieHook=nullptr;
static thread_local bool tInDie=false;
static void serverPlayerDieDetour(void* player,void* source){
    ;
    
    
    if(player && ptrOk(player,8)){
        gServerPlayerVptr=*(void**)player;
        ;
    }
    if(tInDie || !player || !gIs70){ if(gOrigServerDie) gOrigServerDie(player,source); return; }
    tInDie=true;
    DeathRecord* rec=nullptr;
    bool placed=false; BlockPosI gravePos{0,0,0}; BlockPosI deathPos{0,0,0};
    bool havePos=playerPosOf(player,deathPos);
    ;
    if(player && ptrOk(player,0x238)){
        void* bic=*(void**)((char*)player+0x230);
        if(bic && ptrOk(bic,0x24)){
            const float* fp=(const float*)bic;
            ;
        }
    }
    try{
        rec=takeSnapshot(player);
        ;
        
        
        
        tSuppressDrops=true; tDropAttempted=false;
        if(gOrigServerDie) gOrigServerDie(player,source);
        tSuppressDrops=false;
        ;
        if(!tDropAttempted){
            ;
            delete rec; rec=nullptr;
            tInDie=false;
            return;
        }
        clearPlayerInventory(player);
        ;
        if(havePos) placed=placeGrave(player,deathPos,gravePos);
        ;
        if(placed){
            std::lock_guard<std::recursive_mutex> lk(gDeathMutex);
            rec->pos=gravePos;
            rec->dimPtr=getDimensionOf(player);
            rec->idx=gNextIdx++;
            gGraves[{gravePos.x,gravePos.y,gravePos.z}]=rec;
            gByIdx[rec->idx]=rec;
            saveDeathsLocked();
            ;
            ;
            giveObituary(player,rec);
            ;
            rec=nullptr; 
        }else{
            restoreSnapshot(player,rec);
            ;
        }
    }catch(...){
        tSuppressDrops=false;
        ;
        if(rec) restoreSnapshot(player,rec);
    }
    if(rec) delete rec;
    tInDie=false;
    if(!placed && rec==nullptr){
        
    }
}

static DeathRecord* findRecordByPos(const BlockPosI& pos,void* dimPtr);
using DestroyBlockFn=bool(*)(void*,void*,uint8_t);
static DestroyBlockFn gOrigDestroyBlock=nullptr;
static void* gDestroyHook=nullptr;
static bool stackIsObituary(const void* stack);
static void removeObituaryFromPlayer(void* player,int recordIdx){
    void* inv=playerInvObjOf(player);
    if(!inv) return;
    int n=invMainCount(inv);
    for(int i=0;i<n;i++){
        void* st=invMainSlot(inv,i);
        if(st && stackIsObituary(st) && *(short*)((char*)st+0x20)==recordIdx)
            setMainItem(inv,i,emptyStackPtr());
    }
}
static bool destroyBlockDetour(void* gm,void* posPtr,uint8_t face){
    void* player=gm?*(void**)((char*)gm+8):nullptr;
    BlockPosI pos{0,0,0};
    if(posPtr && ptrOk(posPtr,12)) std::memcpy(&pos,posPtr,12);
    bool server=isServerPlayerObj(player);
    void* dimPtr=player?getDimensionOf(player):nullptr;
    bool sneak=player?isSneakingPlayer(player):false;
    if(server) flushPendingChat(player);
    DeathRecord* rec=nullptr;
    bool graveBlock=false;
    bool graveFoundFlag=false;
    int items=0;
    const char* action="none";
    try{
        if(player && ptrOk(player,8)){
            void* bs=blockSourceOf(player);
            void* blk=bs?bsGetBlock(bs,pos):nullptr;
            graveBlock = blk && isGravePerm(blk);
            if(server && graveBlock){
                rec=findRecordByPos(pos,dimPtr);
                items=rec?countStacks(rec):0;
                if(rec) graveFoundFlag=true;
                if(rec){
                    std::lock_guard<std::recursive_mutex> lk(gDeathMutex);
                    auto it=gGraves.find({pos.x,pos.y,pos.z});
                    if(it!=gGraves.end() && it->second==rec){
                        
                        
                        
                        
                        std::string breaker=playerNameOf(player);
                        auto normName=[](std::string s){
                            for(char& c:s) c=(char)std::tolower((unsigned char)c);
                            if(s.rfind("persona.",0)==0) s=s.substr(8);
                            if(s.size()>=5 && s.compare(s.size()-5,5,"_name")==0) s=s.substr(0,s.size()-5);
                            return s;
                        };
                        std::string bN=normName(breaker), rN=normName(rec->name);
                        bool namesMatch = !bN.empty() && !rN.empty() &&
                            (bN==rN || bN.find(rN)!=std::string::npos || rN.find(bN)!=std::string::npos);
                        bool recNameKnown = !rec->name.empty() && rec->name!="Player" &&
                                            rec->name.find('.')==std::string::npos;
                        if(recNameKnown && !namesMatch){
                            chatClient(player,"Only "+rec->name+" can break this grave");
                            ;
                            ;
                            return false;   
                        }
                        
                        
                        int restored=returnItemsToPlayer(player,rec);
                        removeObituaryFromPlayer(player,rec->idx);
                        chatClient(player,"<"+rec->name+"> recovered their items");
                        gGraves.erase(it);
                        gByIdx.erase(rec->idx);
                        delete rec;
                        rec=nullptr;
                        saveDeathsLocked();
                        items=restored;
                        action="breakRestore";
                    }
                }
            }
        }
    }catch(...){ ; action="none(exc)"; }
    ;
    
    
    bool origOk=gOrigDestroyBlock?gOrigDestroyBlock(gm,posPtr,face):false;
    if(server && graveFoundFlag && player){
        
        sendInventoryToClient(player);
        
        
        void* inv=playerInvObjOf(player);
        if(inv){
            int n=invMainCount(inv);
            for(int i=0;i<n && i<36;i++){
                void* st=invMainSlot(inv,i);
                if(st && !stackEmpty(st))
                    ;
            }
        }
        ;
    }
    return origOk;
}

static void chatGraveInfo(void* player,DeathRecord* r){
    if(!player||!r) return;
    std::string d=fmtDate(r->ts);
    if(!d.empty())
        chatClient(player,"<"+r->name+"> died on "+d);
    else
        chatClient(player,"<"+r->name+"> died here");
}
static DeathRecord* findRecordByPos(const BlockPosI& pos,void* dimPtr=nullptr){
    std::lock_guard<std::recursive_mutex> lk(gDeathMutex);
    auto it=gGraves.find({pos.x,pos.y,pos.z});
    if(it==gGraves.end()) return nullptr;
    DeathRecord* r=it->second;
    
    
    if(r->dimPtr && dimPtr && r->dimPtr!=dimPtr) return nullptr;
    return r;
}
static DeathRecord* findRecordByIdx(int idx){
    std::lock_guard<std::recursive_mutex> lk(gDeathMutex);
    auto it=gByIdx.find(idx);
    return it!=gByIdx.end()?it->second:nullptr;
}
static bool stackIsObituary(const void* stack){
    if(!stack) return false;
    void* item=stackItemPtr(stack);
    return item && gObituaryItem && item==gObituaryItem;
}
struct CslStr {
    unsigned char b[24];
    CslStr() { std::memset(b,0,sizeof(b)); }
    CslStr(const CslStr& o) { std::memcpy(b,o.b,sizeof(b)); }
};
using I18nGet1 = CslStr(*)(void*,const void*);
using I18nGetN = CslStr(*)(void*,const void*,uintptr_t,uintptr_t);
static I18nGet1 gOrigI18nGet=nullptr;
static I18nGetN gOrigI18nGetParams=nullptr;
static void* gI18nHook=nullptr;
static void* gI18nParamsHook=nullptr;
static std::string cslToStringUnchecked(const void* p){
    if(!p) return {};
    const unsigned char* b=(const unsigned char*)p;
    if((b[0]&1)==0){ size_t n=b[0]>>1; if(n>22) return {}; return std::string((const char*)b+1,n); }
    const char* data=nullptr; size_t n=0;
    std::memcpy(&data,b+16,8); std::memcpy(&n,b+8,8);
    if(!data || n>1u<<20) return {};
    return std::string(data,n);
}
static const char* graveDisplayForKey(const std::string& k){
    if(k.find("obituary")!=std::string::npos) return "Obituary";
    if(k.find("gravestone")!=std::string::npos) return "Gravestone";
    return nullptr;
}
static bool tryI18nDisplay(const void* key,CslStr& out){
    if(!key || !pStringInit) return false;
    std::string k=cslToStringUnchecked(key);
    const char* disp=graveDisplayForKey(k);
    if(!disp) return false;
    using CslStringInitFn=void(*)(void*,const char*,size_t);
    ((CslStringInitFn)pStringInit)(out.b,disp,std::strlen(disp));
    return true;
}
static CslStr i18nGetDetour(void* self,const void* key){
    CslStr r;
    if(tryI18nDisplay(key,r)) return r;
    return gOrigI18nGet ? gOrigI18nGet(self,key) : CslStr();
}
static CslStr i18nGetParamsDetour(void* self,const void* key,uintptr_t a2,uintptr_t a3){
    CslStr r;
    if(tryI18nDisplay(key,r)) return r;
    return gOrigI18nGetParams ? gOrigI18nGetParams(self,key,a2,a3) : CslStr();
}
extern "C" {
__attribute__((used)) void* gOrigBlockLegacyNameG=nullptr;
__attribute__((used)) void postProcessNameC(void* sret){
    if(!sret || !pStringInit) return;
    std::string s=cslToStringUnchecked(sret);
    const char* disp=graveDisplayForKey(s);
    if(disp){
        std::memset(sret,0,24);
        using CslStringInitFn=void(*)(void*,const char*,size_t);
        ((CslStringInitFn)pStringInit)(sret,disp,std::strlen(disp));
    }
}
}
static void* gBlockLegacyNameHook=nullptr;
__attribute__((naked)) static void blockLegacyNameDetour(void*,void*,void*,void*){
    asm volatile(
        "stp x0, x1, [sp, #-48]!\n"
        "stp x2, x3, [sp, #16]\n"
        "stp x8, x30, [sp, #32]\n"
        "adr x16, gOrigBlockLegacyNameG\n"
        "ldr x16, [x16]\n"
        "blr x16\n"
        "ldr x0, [sp, #32]\n"
        "bl postProcessNameC\n"
        "ldr x30, [sp, #40]\n"
        "add sp, sp, #48\n"
        "ret\n"
        :::"memory");
}
using UseItemFn=bool(*)(void*,void*,uint8_t);
static UseItemFn gOrigUseItem=nullptr;
static void* gUseItemHook=nullptr;
static bool useItemDetour(void* gm,void* item,uint8_t hand){
    ;
    bool r=gOrigUseItem?gOrigUseItem(gm,item,hand):false;
    try{
        void* player=gm?*(void**)((char*)gm+8):nullptr;
        
        
        bool server=isServerPlayerObj(player);
        if(player && server && stackIsObituary(item)){
            int idx=*(short*)((char*)item+0x20);
            DeathRecord* rec=findRecordByIdx(idx);
            
            
            if(rec && isSneakingPlayer(player)){
                std::lock_guard<std::recursive_mutex> lk(gDeathMutex);
                auto it=gByIdx.find(idx);
                if(it!=gByIdx.end()){
                    DeathRecord* r2=it->second;
                    returnItemsToPlayer(player,r2);
                    void* bs=blockSourceOf(player);
                    void* airPerm=gAirPerm;
                    if(bs && airPerm) bsSetBlock(bs,r2->pos,airPerm);
                    
                    void* pinv=*(void**)((char*)player+0x5a8);
                    void* inv=pinv?*(void**)((char*)pinv+0xb8):nullptr;
                    int sel=pinv?*(int*)(char*)pinv:0;
                    if(inv && sel>=0 && sel<36) setMainItem(inv,sel,emptyStackPtr());
                    chatClient(player,"Restored "+r2->name+"'s items");
                    gGraves.erase({r2->pos.x,r2->pos.y,r2->pos.z});
                    gByIdx.erase(it);
                    delete r2;
                    saveDeathsLocked();
                    return true;
                }
            }
            if(rec){
                std::string d=fmtDate(rec->ts);
                chatClient(player,"Obituary: "+rec->name);
                if(!d.empty()) chatClient(player,"Died on "+d);
                char b[128];
                std::snprintf(b,sizeof(b),"at (%d, %d, %d) - contains %d stack(s)",
                              rec->pos.x,rec->pos.y,rec->pos.z,countStacks(rec));
                chatClient(player,b);
                r=true;
            }else{
                chatClient(player,"Obituary: death record not found");
                r=true;
            }
        }
    }catch(...){}
    return r;
}
using UseItemOnFn=int(*)(void*,void*,void*,uint8_t,void*,uint8_t,void*,bool);
static UseItemOnFn gOrigUseItemOn=nullptr;
static void* gUseItemOnHook=nullptr;
static int useItemOnDetour(void* gm,void* item,void* posPtr,uint8_t face,void* hit,uint8_t hand,void* targetBlock,bool first){
    void* player=gm?*(void**)((char*)gm+8):nullptr;
    BlockPosI pos{0,0,0};
    if(posPtr && ptrOk(posPtr,12)) std::memcpy(&pos,posPtr,12);
    bool server=isServerPlayerObj(player);
    void* dimPtr=player?getDimensionOf(player):nullptr;
    bool sneak=player?isSneakingPlayer(player):false;
    bool graveTarget = targetBlock && isGravePerm(targetBlock);
    try{
        if(player && graveTarget){
            DeathRecord* rec = server?findRecordByPos(pos,dimPtr):nullptr;
            int items=rec?countStacks(rec):0;
            if(!server){
                
                
                ;
                return 1;
            }
            if(rec && sneak){
                
                
                int restored=0;
                {
                    std::lock_guard<std::recursive_mutex> lk(gDeathMutex);
                    auto it=gGraves.find({pos.x,pos.y,pos.z});
                    if(it!=gGraves.end() && it->second==rec){
                        DeathRecord* r2=it->second;
                        ;
                        restored=returnItemsToPlayer(player,r2);
                        removeObituaryFromPlayer(player,r2->idx);
                        void* bs=blockSourceOf(player);
                        void* airPerm=gAirPerm;
                        if(bs && airPerm) bsSetBlock(bs,pos,airPerm);
                        chatClient(player,"<"+r2->name+"> recovered their items");
                        gGraves.erase(it);
                        gByIdx.erase(r2->idx);
                        delete r2;
                        saveDeathsLocked();
                        sendInventoryToClient(player);
                        return 1;
                    }
                }
                ;
                return 1;
            }
            
            
            ;
            return 1;
        }
        if(player && stackIsObituary(item)){
            if(server){
                int idx=*(short*)((char*)item+0x20);
                DeathRecord* rec=findRecordByIdx(idx);
                if(rec) chatGraveInfo(player,rec);
            }
        }
    }catch(...){}
    if(player){
        DeathRecord* rec0=nullptr;
        if(server) rec0=findRecordByPos(pos,dimPtr);
        ;
    }
    return gOrigUseItemOn?gOrigUseItemOn(gm,item,posPtr,face,hit,hand,targetBlock,first):0;
}

static void creativeDetour(void* initializer,void const* worldVersion){
    gCreative.reset();
    ;
    if(gOrigCreativeFn) gOrigCreativeFn(initializer,worldVersion);
    ;
    auto attached=gCreative.attachInitializer(initializer);
    if(!attached){ ; return; }
    void* itemReg=nullptr;
    auto regSH=gCreative.bindings().lockItemRegistry(gCreative.initializerNative());
    if(regSH) itemReg=regSH.get();
    {
        if(itemReg) gItemRegistry=itemReg;
        gGravePerm=nullptr; gDirtPerm=nullptr; gAirPerm=nullptr;
        gPaperItem=nullptr;
        for(int i=0;i<8;i++) gRegisteredRecipeMgr[i]=nullptr;
        gReadableMemCount=0;
        
        
        
        {
            std::lock_guard<std::recursive_mutex> lk(gDeathMutex);
            gGraves.clear();
            gByIdx.clear();
            gPendingChat.clear();
            gPersistLoaded=false;
            loadPersistedLocked();
        }
        gRegisteredRecipeMgrCount=0; gRecipeDoneThisWorld=false; gRecipeFastForward.store(false);
        gCraftingTagsOwned[0]=nullptr; gCraftingTagsVec[0]=gCraftingTagsVec[1]=nullptr;
        ;
    }
    ;
    if(itemReg) registerObituaryItem(itemReg);
    ;
    ;
    void* graveLegacy=lookupBlockLegacy(kGraveBlockId);
    ;
    if(graveLegacy && ptrOk(graveLegacy,0x208)){
        gGravePerm=*(void**)((char*)graveLegacy+0x200);
        ;
    }
    {
        void* dirtLegacy=lookupBlockLegacy("minecraft:dirt");
        ;
        if(dirtLegacy && ptrOk(dirtLegacy,0x208)){
            gDirtPerm=*(void**)((char*)dirtLegacy+0x200);
            ;
        }
        void* airLegacy=lookupBlockLegacy("minecraft:air");
        ;
        if(airLegacy && ptrOk(airLegacy,0x208)){
            void* ap=*(void**)((char*)airLegacy+0x200);
            if(ap && ptrOk(ap,8) && blockNameOfPerm(ap)=="minecraft:air") gAirPerm=ap;
            ;
        }
    }
    
    if(gCapturedRecipeMgr && !gRecipeDoneThisWorld){
        alignas(16) uint8_t dX7[48]={0};
        makeFakeX7(dX7,nullptr);
        bool ctOk=gCraftingTagsOwned[0] && gCraftingTagsVec[0] && gCraftingTagsVec[1]>gCraftingTagsVec[0];
        if(ctOk) registerGraveRecipe(gCapturedRecipeMgr,(void*)gCraftingTagsVec,(void*)dX7,gCapturedRecipeStack1);
    }
    gCreative.finalize();
}

class GravestoneMod {
public:
    bool load(pl::mod::ModContext& ctx){
        (void)ctx;
        ;
        dl_iterate_phdr(find_base,nullptr);
        dl_iterate_phdr(find_build_id,nullptr);
        collectReadableMem();
        gIs70 = gBuildIdOk && std::memcmp(gBuildId,kBuildId70,20)==0;
        ;
        char b[160];
        int n=snprintf(b,sizeof(b),"build-id=");
        for(int i=0;i<20 && n<150;i++) n+=snprintf(b+n,sizeof(b)-n,"%02x",gBuildIdOk?gBuildId[i]:0);
        ;
        if(!gIs70){
            ;
            return true;
        }
        resolveRvas();
        installEarlyHooks();
        return true;
    }
    bool enable(pl::mod::ModContext&){
        if(!gIs70) return true;
        if(mWorker.joinable()) return true;
        mStop.store(false);
        mWorker=std::thread([this]{ deferredEnable(); });
        return true;
    }
    bool disable(pl::mod::ModContext&){
        ;
        mStop.store(true);
        if(mWorker.joinable()) mWorker.join();
        for(int i=0;i<7;i++) if(gAssetHooks[i]) bcUnhook(gAssetHooks[i]);
        if(gCreativeHook) bcUnhook(gCreativeHook);
        if(gRecipeHook) bcUnhook(gRecipeHook);
        if(gParseCStrHook) bcUnhook(gParseCStrHook);
        if(gParseStrHook) bcUnhook(gParseStrHook);
        if(gDropEquipSrcHook) bcUnhook(gDropEquipSrcHook);
        if(gDropEquipNoArgHook) bcUnhook(gDropEquipNoArgHook);
        if(gEquipDropperHook) bcUnhook(gEquipDropperHook);
        if(gSlot165LoopHook) bcUnhook(gSlot165LoopHook);
        if(gSpawnDropHelperHook) bcUnhook(gSpawnDropHelperHook);
        if(gDropAllInvHook) bcUnhook(gDropAllInvHook);
        if(gPlayerDropHook) bcUnhook(gPlayerDropHook);
        if(gServerDieHook) bcUnhook(gServerDieHook);
        if(gDestroyHook) bcUnhook(gDestroyHook);
        if(gUseItemHook) bcUnhook(gUseItemHook);
        if(gUseItemOnHook) bcUnhook(gUseItemOnHook);
        if(gI18nHook) bcUnhook(gI18nHook);
        if(gI18nParamsHook) bcUnhook(gI18nParamsHook);
        if(gBlockLegacyNameHook) bcUnhook(gBlockLegacyNameHook);
        gServerDieHook=gDestroyHook=gUseItemHook=gUseItemOnHook=nullptr;
        return true;
    }
    bool unload(pl::mod::ModContext&){ return true; }
private:
    void deferredEnable(){
        for(int i=0;i<1800 && !mStop.load();++i){
            auto st=gCreative.resolveExact126443();
            if(st){
                shadowhook_init(SHADOWHOOK_MODE_SHARED,false);
                ;
                if(gBase==0){
                    
                    dl_iterate_phdr(find_base,nullptr);
                    dl_iterate_phdr(find_build_id,nullptr);
                    gIs70 = gBuildIdOk && std::memcmp(gBuildId,kBuildId70,20)==0;
                    if(gIs70) resolveRvas();
                    ;
                    if(!gIs70) return;
                }
                installHooks();
                return;
            }
            if(st.error!=Error::MinecraftModuleNotFound){
                ;
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
    void* gParseCStrHook=nullptr;
    void* gParseStrHook=nullptr;
    bool mEarlyDone=false;
    void installEarlyHooks(){
        if(mEarlyDone || !gIs70 || !gBase) return;
        mEarlyDone=true;
        shadowhook_init(SHADOWHOOK_MODE_SHARED,false);
        if(!gParseCStrHook) gParseCStrHook=bcHook((void*)pJsonParseCStr,(void*)&parseCStrDetour,(void**)&gOrigParseCStr);
        if(!gParseStrHook) gParseStrHook=bcHook((void*)pJsonParseStr,(void*)&parseStrDetour,(void**)&gOrigParseStr);
        void* ao=nullptr;
        if(pAssetOpen && !gAssetHooks[0]){ gAssetHooks[0]=bcHook((void*)pAssetOpen,(void*)&assetOpenDetour,(void**)&ao); gOrigOpen=(AssetOpenFn)ao; }
        ao=nullptr;
        if(pAssetLen && !gAssetHooks[1]){ gAssetHooks[1]=bcHook((void*)pAssetLen,(void*)&assetLenDetour,(void**)&ao); gOrigLen=(AssetLenFn)ao; }
        ao=nullptr;
        if(pAssetLen64 && !gAssetHooks[2]){ gAssetHooks[2]=bcHook((void*)pAssetLen64,(void*)&assetLen64Detour,(void**)&ao); gOrigLen64=(AssetLen64Fn)ao; }
        ao=nullptr;
        if(pAssetRead && !gAssetHooks[3]){ gAssetHooks[3]=bcHook((void*)pAssetRead,(void*)&assetReadDetour,(void**)&ao); gOrigRead=(AssetReadFn)ao; }
        ao=nullptr;
        if(pAssetSeek64 && !gAssetHooks[4]){ gAssetHooks[4]=bcHook((void*)pAssetSeek64,(void*)&assetSeek64Detour,(void**)&ao); gOrigSeek64=(AssetSeek64Fn)ao; }
        ao=nullptr;
        if(pAssetClose && !gAssetHooks[5]){ gAssetHooks[5]=bcHook((void*)pAssetClose,(void*)&assetCloseDetour,(void**)&ao); gOrigClose=(AssetCloseFn)ao; }
        ao=nullptr;
        if(pAssetOpenFd64 && !gAssetHooks[6]){ gAssetHooks[6]=bcHook((void*)pAssetOpenFd64,(void*)&assetOpenFd64Detour,(void**)&ao); gOrigOpenFd64=(AssetOpenFd64Fn)ao; }
    }
    void installHooks(){
        collectReadableMem();
        auto hook=[&](uintptr_t target,void* detour,void** orig,const char* name){
            if(!target){ ; ; return (void*)nullptr; }
            if(gBase && (target<gBase || target>=gBase+gModuleSize)){
                ;
                ;
                return (void*)nullptr;
            }
            void* h=bcHook((void*)target,detour,orig);
            ;
            ;
            return h;
        };
        void* ct=gCreative.bindings().addLooseCreativeItemsTarget;
        if(ct) gCreativeHook=hook((uintptr_t)ct,(void*)&creativeDetour,(void**)&gOrigCreativeFn,"CreativeInit");
        else ;
        gRecipeHook=hook(pAddShapedWrapper,(void*)&recipeWrapperDetour,(void**)&gOrigRecipeWrapper,"RecipeWrapper");
        if(!gParseCStrHook) gParseCStrHook=hook(pJsonParseCStr,(void*)&parseCStrDetour,(void**)&gOrigParseCStr,"JsonParseCStr");
        if(!gParseStrHook) gParseStrHook=hook(pJsonParseStr,(void*)&parseStrDetour,(void**)&gOrigParseStr,"JsonParseStr");
        gServerDieHook=hook(pServerPlayerDie,(void*)&serverPlayerDieDetour,(void**)&gOrigServerDie,"ServerPlayerDie");
        gDropEquipSrcHook=hook(pDropEquipSrcFn,(void*)&dropEquipSrcDetour,(void**)&gOrigDropEquipSrc,"DropEquipSrc");
        gDropEquipNoArgHook=hook(pDropEquipNoArgFn,(void*)&dropEquipNoArgDetour,(void**)&gOrigDropEquipNoArg,"DropEquipNoArg");
        gEquipDropperHook=hook(pEquipDropper,(void*)&equipDropperDetour,(void**)&gOrigEquipDropper,"EquipDropper");
        gSlot165LoopHook=hook(pSlot165Loop,(void*)&slot165LoopDetour,(void**)&gOrigSlot165Loop,"Slot165Loop");
        gSpawnDropHelperHook=hook(pSpawnDropHelper,(void*)&spawnDropHelperDetour,(void**)&gOrigSpawnDropHelper,"SpawnDropHelper");
        gDropAllInvHook=hook(pDropAllInvFn,(void*)&dropAllInvDetour,(void**)&gOrigDropAllInv,"DropAllInv");
        gPlayerDropHook=hook(pPlayerDropFn,(void*)&playerDropDetour,(void**)&gOrigPlayerDrop,"PlayerDrop");
        gDestroyHook=hook(pGMdestroyBlock,(void*)&destroyBlockDetour,(void**)&gOrigDestroyBlock,"GMdestroyBlock");
        gUseItemHook=hook(pGMuseItem,(void*)&useItemDetour,(void**)&gOrigUseItem,"GMuseItem");
        gUseItemOnHook=hook(pGMuseItemOn,(void*)&useItemOnDetour,(void**)&gOrigUseItemOn,"GMuseItemOn");
        gI18nHook=hook(pI18nGet,(void*)&i18nGetDetour,(void**)&gOrigI18nGet,"I18nGet");
        gI18nParamsHook=hook(pI18nGetParams,(void*)&i18nGetParamsDetour,(void**)&gOrigI18nGetParams,"I18nGetParams");
        {
            void* blOrig=nullptr;
            gBlockLegacyNameHook=bcHook((void*)pBlockLegacyDesc,(void*)&blockLegacyNameDetour,&blOrig);
            gOrigBlockLegacyNameG=blOrig;
        }
        void* ao=nullptr;
        if(pAssetOpen && !gAssetHooks[0]){ gAssetHooks[0]=bcHook((void*)pAssetOpen,(void*)&assetOpenDetour,(void**)&ao); gOrigOpen=(AssetOpenFn)ao; }
        ao=nullptr;
        if(pAssetLen && !gAssetHooks[1]){ gAssetHooks[1]=bcHook((void*)pAssetLen,(void*)&assetLenDetour,(void**)&ao); gOrigLen=(AssetLenFn)ao; }
        ao=nullptr;
        if(pAssetLen64 && !gAssetHooks[2]){ gAssetHooks[2]=bcHook((void*)pAssetLen64,(void*)&assetLen64Detour,(void**)&ao); gOrigLen64=(AssetLen64Fn)ao; }
        ao=nullptr;
        if(pAssetRead && !gAssetHooks[3]){ gAssetHooks[3]=bcHook((void*)pAssetRead,(void*)&assetReadDetour,(void**)&ao); gOrigRead=(AssetReadFn)ao; }
        ao=nullptr;
        if(pAssetSeek64 && !gAssetHooks[4]){ gAssetHooks[4]=bcHook((void*)pAssetSeek64,(void*)&assetSeek64Detour,(void**)&ao); gOrigSeek64=(AssetSeek64Fn)ao; }
        ao=nullptr;
        if(pAssetClose && !gAssetHooks[5]){ gAssetHooks[5]=bcHook((void*)pAssetClose,(void*)&assetCloseDetour,(void**)&ao); gOrigClose=(AssetCloseFn)ao; }
        ao=nullptr;
        if(pAssetOpenFd64 && !gAssetHooks[6]){ gAssetHooks[6]=bcHook((void*)pAssetOpenFd64,(void*)&assetOpenFd64Detour,(void**)&ao); gOrigOpenFd64=(AssetOpenFd64Fn)ao; }
        ao=nullptr;
        ;
    }
    std::atomic_bool mStop{false};
    std::thread mWorker;
};

extern "C" PL_EXPORT ::pl::mod::ModRegistration* PLGetModRegistration(){
    static GravestoneMod* p=new GravestoneMod();
    static auto reg=::pl::mod::detail::makeRegistration(*p);
    return &reg;
}
