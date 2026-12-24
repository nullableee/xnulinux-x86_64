#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Compile actual 0033/0034 IOService root-media code (and unchanged native
publication/provider helpers) from in-memory patch replay. Fake registry
instances, notification locks and genuine-class presence only. Prove hosted
NULL/non-IOKit root no longer requires nonexistent storage classes, while
real provider chains, native architecture checks and publication are intact.
No device, filesystem, kernel, VM, fake registered storage class or privilege.
"""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile
root=Path(__file__).resolve().parents[2]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument("--source-root",type=Path,
    default=Path(os.environ.get("XNU_SOURCE_ROOT",str(Path.home()/"w/build/xnulinux-linux-cross/source"))))
args=parser.parse_args()
orig=(args.source_root/"iokit/Kernel/IOService.cpp").read_text()
for name in ("0033-linux64-x86-null-iokit-root-media.patch","0034-linux64-x86-required-media-classes.patch"):
    patch=(root/"patches"/name).read_text();cursor=0
    for hunk in re.split(r"^@@ .*? @@.*\n",patch,flags=re.M)[1:]:
        lines=hunk.splitlines(keepends=True)
        before="".join(l[1:] for l in lines if l.startswith((" ","-")))
        after="".join(l[1:] for l in lines if l.startswith((" ","+")))
        at=orig.index(before,cursor);orig=orig[:at]+after+orig[at+len(before):];cursor=at+len(after)
start=orig.index("struct FindRootMediaContext {")
end=orig.index("\n}\n",orig.index("IOService::canTerminateForReplacement(",start))+2
impl=orig[start:end]
source=r'''
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
struct Assertion {};
struct Panic {};
static const char *last_panic=nullptr;
static bool expect_panic=false;
[[noreturn,maybe_unused]] static void panic(const char *text,...){last_panic=text;if(expect_panic)throw Panic{};std::fprintf(stderr,"Unexpected panic: %s\n",text);std::abort();}
static bool expect_assert=false;
[[noreturn]] static void fixture_fail(const char *expr,int line) {
    if(expect_assert)throw Assertion{};
    std::fprintf(stderr,"Unexpected assertion %s at %d\n",expr,line);std::abort();
}
#undef assert
#define assert(x) ((x)?(void)0:fixture_fail(#x,__LINE__))
class IOService;
class OSArray;
class OSObject {};
class OSMetaClass {
public:
    static const OSMetaClass *getMetaClassWithName(const char *name);
    bool applyToInstances(bool (*fn)(const OSObject *,void *),void *ctx) const;
};
static OSMetaClass actual_block,actual_media;
static const char *gIOBlockStorageDriverKey="IOBlockStorageDriver";
static const char *gIOMediaKey="IOMedia";
static const char *gIOPrimaryDriverTerminateOptionsKey="IOPrimaryDriverTerminateOptions";
static const char *gIOFirstPublishNotification="first publish",*gIOMatchedNotification="matched",*gIOFirstMatchNotification="first match";
#define kIOServiceUserInvisibleMatchState 1u
#define kIOServiceMatchedState 2u
#define kIOServiceFirstMatchState 4u
#define kIOServiceUserUnhidden 8u
#define kIOPMDriverClassStorage 9u
#define kIOServiceRootMediaParentInvalid (reinterpret_cast<IOService *>(~(uintptr_t)0))
static IOService *gIOServiceRootMediaParent;
static bool gIOServiceHideIOMedia,block_present,media_present,late_media;
static unsigned long linux64_hook;
static bool notify_locked;
static unsigned int lock_count,unlock_count,block_lookups,media_lookups,applies,provider_walks,casts,arrays_live,pm_count,log_count;
static std::vector<IOService *> media_instances;
class OSArray {
public:
    std::vector<const OSObject *> items;
    unsigned int notification=99;
    explicit OSArray(unsigned int kind=99):notification(kind){arrays_live++;}
    static OSArray *withObjects(const OSObject **p,unsigned int n) {
        assert(!notify_locked&&n==1&&p&&*p);OSArray *a=new OSArray;a->items.push_back(*p);return a;
    }
    void setObject(const OSObject *p){assert(p&&!notify_locked);items.push_back(p);}
    const OSObject *getObject(unsigned int i){return i<items.size()?items[i]:nullptr;}
    void release(){assert(arrays_live);arrays_live--;delete this;}
};
#define OSSafeReleaseNULL(x) do{if(x){(x)->release();(x)=nullptr;}}while(0)
static void lock_notify(){assert(!notify_locked);notify_locked=true;lock_count++;}
static void unlock_notify(){assert(notify_locked);notify_locked=false;unlock_count++;
    // Genuine class registers after the first lookup but before the
    // hosted NULL unhide recheck. It is not a fabricated storage class.
    if(late_media&&!gIOServiceHideIOMedia)media_present=true;
}
#define LOCKWRITENOTIFY() lock_notify()
#define UNLOCKNOTIFY() unlock_notify()
static void IOLog(const char *fmt,...){(void)fmt;log_count++;}
class IOService:public OSObject {
public:
    IOService *provider=nullptr;
    bool block=false,arb=false,primary=true;
    unsigned int __state[2]={0,0};
    unsigned int copied[3]={0,0,0},invoked[3]={0,0,0},pm=0;
    IOService *getProvider(){assert(!notify_locked);provider_walks++;return provider;}
    IOService *metaCast(const OSMetaClass *cls){assert(cls==&actual_block&&block_present&&!notify_locked);casts++;return block?this:nullptr;}
    void addPMDriverClass(unsigned int c){assert(c==kIOPMDriverClassStorage&&block&&!notify_locked);pm++;pm_count++;}
    void lockForArbitration(bool wait){assert(wait&&!arb&&!notify_locked);arb=true;}
    void unlockForArbitration(){assert(arb&&!notify_locked);arb=false;}
    OSArray *copyNotifiers(const char *name,unsigned int a,unsigned int b){
        assert(arb&&!notify_locked&&!a&&b==0xffffffff);unsigned int kind;
        if(name==gIOFirstPublishNotification)kind=0;
        else if(name==gIOMatchedNotification)kind=1;
        else {assert(name==gIOFirstMatchNotification);kind=2;}
        copied[kind]++;return new OSArray(kind);
    }
    void invokeNotifiers(OSArray **n){assert(!arb&&!notify_locked&&n);if(*n){assert((*n)->notification<3);invoked[(*n)->notification]++;(*n)->release();*n=nullptr;}}
    bool propertyExists(const char *key){assert(key==gIOPrimaryDriverTerminateOptionsKey);return primary;}
    const char *getName(){return "fixture";}
    unsigned long long getRegistryEntryID(){return 1;}
    bool hasParent(IOService *parent);
    static bool publishHiddenMediaApplier(const OSObject *entry,void *context);
    static void publishHiddenMedia(IOService *parent);
    static void setRootMedia(IOService *root);
    static bool canTerminateForReplacement(IOService *client);
};
const OSMetaClass *OSMetaClass::getMetaClassWithName(const char *name) {
    assert(!notify_locked);
    if(name==gIOBlockStorageDriverKey){block_lookups++;return block_present?&actual_block:nullptr;}
    assert(name==gIOMediaKey);media_lookups++;return media_present?&actual_media:nullptr;
}
bool OSMetaClass::applyToInstances(bool (*fn)(const OSObject *,void *),void *ctx) const {
    assert(this==&actual_media&&media_present&&!notify_locked);applies++;
    for(IOService *svc:media_instances)assert(!fn(svc,ctx));
    return true;
}
// All includes above have already seen the compiler's native architecture;
// this second build tests the actual preprocessor guard, not an ARM ABI.
#if FIXTURE_NON_X86
#undef __x86_64__
#endif
// Match a release kernel where assert() is compiled away. Only actual XNU
// extracted source loses assertions; mocks and test expectations still
// enforce their checks. Hosted nonnull missing classes must explicitly panic.
#if FIXTURE_RELEASE
#undef assert
#define assert(x) ((void)0)
#endif
''' + impl + r'''
#undef assert
#define assert(x) ((x)?(void)0:fixture_fail(#x,__LINE__))
static IOService root_node,mid,driver,inside,inside2,outside,already_visible,other,unmatched;
static void reset(bool hosted,bool block,bool media) {
    assert(!notify_locked&&!arrays_live);linux64_hook=hosted;block_present=block;media_present=media;late_media=false;
    gIOServiceRootMediaParent=kIOServiceRootMediaParentInvalid;gIOServiceHideIOMedia=true;
    lock_count=unlock_count=block_lookups=media_lookups=applies=provider_walks=casts=pm_count=log_count=0;
    root_node=IOService{};mid=IOService{};driver=IOService{};inside=IOService{};inside2=IOService{};outside=IOService{};
    already_visible=IOService{};other=IOService{};unmatched=IOService{};
    root_node.provider=&mid;mid.provider=&driver;driver.block=true;
    inside.provider=&root_node;inside2.provider=&driver;already_visible.provider=&driver;
    outside.provider=&other;unmatched.provider=&other;
    inside.__state[0]=kIOServiceUserInvisibleMatchState|kIOServiceMatchedState|kIOServiceFirstMatchState;
    inside2.__state[0]=kIOServiceUserInvisibleMatchState|kIOServiceMatchedState;
    outside.__state[0]=kIOServiceUserInvisibleMatchState|kIOServiceFirstMatchState;
    unmatched.__state[0]=kIOServiceUserInvisibleMatchState;
    already_visible.__state[0]=kIOServiceMatchedState;
    media_instances={&inside,&inside2,&outside,&unmatched,&already_visible};
}
static void clean(){assert(!notify_locked&&!arrays_live&&lock_count==unlock_count);for(IOService *s:media_instances)assert(!s->arb);}
static bool visible(const IOService &s){return !(s.__state[0]&kIOServiceUserInvisibleMatchState);}
static void notifications(const IOService &s,unsigned int p,unsigned int m,unsigned int f){
    assert(s.copied[0]==p&&s.copied[1]==m&&s.copied[2]==f&&s.invoked[0]==p&&s.invoked[1]==m&&s.invoked[2]==f);
}
static void all_visible(){
    assert(visible(inside)&&visible(inside2)&&visible(outside)&&visible(unmatched)&&visible(already_visible));
    assert(inside.__state[1]==kIOServiceUserUnhidden&&inside2.__state[1]==kIOServiceUserUnhidden&&outside.__state[1]==kIOServiceUserUnhidden&&unmatched.__state[1]==kIOServiceUserUnhidden);
    assert(!already_visible.__state[1]);
    notifications(inside,1,1,1);notifications(inside2,1,1,0);notifications(outside,1,0,1);notifications(unmatched,1,0,0);notifications(already_visible,0,0,0);
}
#define FAILS(stmt) do{expect_assert=true;bool failed=false;try{stmt;}catch(const Assertion&){failed=true;}expect_assert=false;assert(failed);clean();}while(0)
#define PANICS(stmt,needle) do{expect_panic=true;last_panic=nullptr;bool failed=false;try{stmt;}catch(const Panic&){failed=true;}expect_panic=false;assert(failed&&last_panic&&strstr(last_panic,needle));clean();}while(0)
int main(){
#if defined(__x86_64__)
    // Hosted md0 NULL root with no kext classes: perform native sentinel
    // transition and global unhide, but never invent a provider/meta class.
    reset(true,false,false);media_instances.clear();IOService::setRootMedia(nullptr);clean();
    assert(gIOServiceRootMediaParent==nullptr&&!gIOServiceHideIOMedia&&!block_lookups&&media_lookups==2&&!applies&&!casts&&!pm_count&&lock_count==2);
    assert(!IOService::canTerminateForReplacement(&other));
    unsigned int m=media_lookups;IOService::setRootMedia(nullptr);clean();assert(media_lookups==m&&lock_count==3);
    reset(true,false,false);media_instances.clear();gIOServiceRootMediaParent=nullptr;gIOServiceHideIOMedia=false;
    IOService::setRootMedia(nullptr);clean();assert(!block_lookups&&!media_lookups&&!applies&&lock_count==1);
    IOService::publishHiddenMedia(nullptr);clean();assert(media_lookups==1&&!applies&&!gIOServiceHideIOMedia);
    // Genuine IOMedia already present or registered just after the unhide
    // uses precisely the original instance and notifier behavior.
    reset(true,false,true);IOService::setRootMedia(nullptr);clean();all_visible();
    assert(!block_lookups&&media_lookups==1&&applies==1&&!gIOServiceHideIOMedia&&!pm_count);
    reset(true,false,false);late_media=true;IOService::setRootMedia(nullptr);clean();all_visible();
    assert(media_present&&media_lookups==2&&applies==1&&!block_lookups);
    // Missing class must NOT be tolerated for any actual nonnull root or
    // provider chain that fails driver resolution on a hosted guest.
    reset(true,false,false);PANICS(IOService::setRootMedia(&root_node),"IOBlockStorageDriver class required for non-null root");
    assert(gIOServiceRootMediaParent==kIOServiceRootMediaParentInvalid&&gIOServiceHideIOMedia&&!applies&&!lock_count&&block_lookups==1);
    reset(true,true,false);PANICS(IOService::setRootMedia(&root_node),"IOMedia class required for non-null media parent");
    assert(gIOServiceRootMediaParent==&driver&&gIOServiceHideIOMedia&&!applies&&pm_count==1&&block_lookups==1&&media_lookups==1);
    reset(true,true,false);PANICS(IOService::setRootMedia(&other),"IOMedia class required for non-null root");
    assert(gIOServiceRootMediaParent==nullptr&&gIOServiceHideIOMedia&&!pm_count&&!applies&&media_lookups==1);
    reset(true,true,false);PANICS(IOService::publishHiddenMedia(&driver),"IOMedia class required for non-null media parent");assert(gIOServiceHideIOMedia&&!lock_count&&!applies);
    reset(true,true,true);IOService::setRootMedia(&other);clean();all_visible();assert(gIOServiceRootMediaParent==nullptr&&!gIOServiceHideIOMedia&&!pm_count&&block_lookups==1&&media_lookups==2);
#else
    // x86-only guard must not relax native/non-x86 behavior even if a
    // test shim sets linux64_hook in the other-architecture preprocessing.
#if !FIXTURE_RELEASE
    reset(true,false,false);FAILS(IOService::setRootMedia(nullptr));assert(block_lookups==1&&!lock_count&&!media_lookups);
    reset(true,true,false);FAILS(IOService::publishHiddenMedia(nullptr));assert(media_lookups==1&&!lock_count);
#endif
#endif
    // Native path always looks up genuine classes, even with NULL root.
    // Native RELEASE assertion semantics are deliberately unchanged; do
    // not execute its missing-class panic/UB path when assert is absent.
#if !FIXTURE_RELEASE
    reset(false,false,false);FAILS(IOService::setRootMedia(nullptr));assert(block_lookups==1&&!media_lookups&&!lock_count&&gIOServiceRootMediaParent==kIOServiceRootMediaParentInvalid);
    reset(false,true,false);FAILS(IOService::setRootMedia(nullptr));assert(block_lookups==1&&media_lookups==1&&gIOServiceHideIOMedia&&!applies);
#endif
    reset(false,true,true);IOService::setRootMedia(nullptr);clean();all_visible();
    assert(block_lookups==1&&media_lookups==1&&gIOServiceRootMediaParent==nullptr&&!gIOServiceHideIOMedia&&!pm_count);
    // Actual root provider chain: only hidden descendant media unhide,
    // root driver gets PM class once and stays protected from replacement.
    for(bool hosted:{false,true}){
        reset(hosted,true,true);IOService::setRootMedia(&root_node);clean();
        assert(gIOServiceRootMediaParent==&driver&&gIOServiceHideIOMedia&&driver.pm==1&&pm_count==1&&casts==3&&block_lookups==1&&media_lookups==1&&applies==1);
        assert(visible(inside)&&visible(inside2)&&!visible(outside)&&!visible(unmatched)&&visible(already_visible));
        notifications(inside,1,1,1);notifications(inside2,1,1,0);notifications(outside,0,0,0);notifications(unmatched,0,0,0);notifications(already_visible,0,0,0);
        assert(!IOService::canTerminateForReplacement(&driver));assert(IOService::canTerminateForReplacement(&other));
        other.primary=false;assert(!IOService::canTerminateForReplacement(&other));
        IOService::setRootMedia(&root_node);clean();assert(pm_count==1&&applies==1&&gIOServiceRootMediaParent==&driver);
        IOService::setRootMedia(nullptr);clean();assert(pm_count==1&&applies==1&&gIOServiceRootMediaParent==&driver&&gIOServiceHideIOMedia);
    }
    std::puts("PASS: actual 0033/0034 hosted NULL root/media absence, genuine class publication/late recheck, native/non-null strict paths, root-media sentinel/notification/PM behavior");
    return 0;
}
'''
with tempfile.TemporaryDirectory(prefix="xnu-null-root-media-") as temp:
    c=Path(temp)/"fixture.cpp";b=Path(temp)/"fixture";c.write_text(source)
    for nonx86,release in ((0,0),(0,1),(1,0)):
        subprocess.run([os.environ.get("CXX","c++"),"-std=gnu++17",f"-DFIXTURE_NON_X86={nonx86}",f"-DFIXTURE_RELEASE={release}","-O2","-Wall","-Wextra","-Werror","-fsanitize=undefined",str(c),"-o",str(b)],check=True)
        subprocess.run([str(b)],check=True)
