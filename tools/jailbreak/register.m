// Registers TincMesh with LaunchServices the way TrollStore does, including
// the plugin's data container (Procursus uicache leaves it null).
#import <Foundation/Foundation.h>
#import <Security/Security.h>
@interface LSApplicationWorkspace : NSObject
+ (id)defaultWorkspace;
- (BOOL)registerApplicationDictionary:(NSDictionary *)d;
@end
typedef struct __SecCode *SecStaticCodeRef;
extern OSStatus SecStaticCodeCreateWithPathAndAttributes(CFURLRef, uint32_t, CFDictionaryRef, SecStaticCodeRef *);
extern OSStatus SecCodeCopySigningInformation(SecStaticCodeRef, uint32_t, CFDictionaryRef *);
static NSDictionary *ents(NSString *path) {
  SecStaticCodeRef c = NULL; CFDictionaryRef info = NULL;
  SecStaticCodeCreateWithPathAndAttributes((__bridge CFURLRef)[NSURL fileURLWithPath:path], 0, NULL, &c);
  if (!c) return @{};
  SecCodeCopySigningInformation(c, 1 << 2 /* kSecCSRequirementInformation|entitlements */, &info);
  NSDictionary *d = (__bridge_transfer NSDictionary *)info;
  CFRelease(c);
  return d[@"entitlements-dict"] ?: @{};
}
static NSDictionary *env(NSString *container) {
  return @{@"CFFIXED_USER_HOME": container, @"HOME": container, @"TMPDIR": [container stringByAppendingPathComponent:@"tmp"]};
}
static NSDictionary *common(NSString *bid, NSString *path, NSString *container, NSDictionary *e, NSDictionary *groups) {
  return @{@"CFBundleIdentifier": bid, @"CodeInfoIdentifier": bid, @"CompatibilityState": @0,
           @"Container": container, @"EnvironmentVariables": env(container), @"Path": path,
           @"IsContainerized": @YES, @"SignerOrganization": @"Apple Inc.", @"SignatureVersion": @132352,
           @"SignerIdentity": @"Apple iPhone OS Application Signing", @"IsAdHocSigned": @YES,
           @"Entitlements": e, @"GroupContainers": groups};
}
int main(int argc, char **argv) { @autoreleasepool {
  if (argc != 6) { fprintf(stderr, "usage: register app-path app-container plugin-container group-id group-path\n"); return 2; }
  NSString *app = @(argv[1]), *appC = @(argv[2]), *plugC = @(argv[3]);
  NSDictionary *groups = @{@(argv[4]): @(argv[5])};
  NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[app stringByAppendingPathComponent:@"Info.plist"]];
  NSString *bid = info[@"CFBundleIdentifier"];
  NSMutableDictionary *d = [common(bid, app, appC, ents(app), groups) mutableCopy];
  d[@"ApplicationType"] = @"User"; d[@"IsDeletable"] = @YES; d[@"LSInstallType"] = @1;
  d[@"HasMIDBasedSINF"] = @0; d[@"MissingSINF"] = @0; d[@"FamilyID"] = @0; d[@"IsOnDemandInstallCapable"] = @0;
  NSMutableDictionary *plugins = [NSMutableDictionary dictionary];
  NSString *pdir = [app stringByAppendingPathComponent:@"PlugIns"];
  for (NSString *n in [[NSFileManager defaultManager] contentsOfDirectoryAtPath:pdir error:nil]) {
    if (![n hasSuffix:@".appex"]) continue;
    NSString *pp = [pdir stringByAppendingPathComponent:n];
    NSString *pbid = [NSDictionary dictionaryWithContentsOfFile:[pp stringByAppendingPathComponent:@"Info.plist"]][@"CFBundleIdentifier"];
    NSMutableDictionary *p = [common(pbid, pp, plugC, ents(pp), groups) mutableCopy];
    p[@"ApplicationType"] = @"PluginKitPlugin"; p[@"PluginOwnerBundleID"] = bid;
    plugins[pbid] = p;
    printf("plugin %s ents=%lu\n", pbid.UTF8String, (unsigned long)[p[@"Entitlements"] count]);
  }
  d[@"_LSBundlePlugins"] = plugins;
  printf("app %s ents=%lu\n", bid.UTF8String, (unsigned long)[d[@"Entitlements"] count]);
  BOOL ok = [[LSApplicationWorkspace defaultWorkspace] registerApplicationDictionary:d];
  printf("registered: %d\n", ok);
  return ok ? 0 : 1;
} }
