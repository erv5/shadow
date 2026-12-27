#import <Foundation/Foundation.h>

#import "../common.h"
#import <Shadow/SHDWPlugin.h>
#import <libSandy.h>
#import <dlfcn.h>

// Same source the framework uses for the executable path (Choicy-derived:
// least side effects possible — see Core+Utilities.m).
extern char*** _NSGetArgv();

%ctor {
    // Determine the application we're injected into.
    NSString* bundleIdentifier = [NSBundle mainBundle].bundleIdentifier;

    // Injected into SpringBoard: nothing to do — the hook_springboard group
    // was removed in v5, and vnode hiding is per-app only (SB holds no lease;
    // the daemon owns recovery).
    if([bundleIdentifier isEqualToString:@"com.apple.springboard"]) {
        return;
    }

    NSString* executablePath = @(**_NSGetArgv());
    NSString* bundleType = [[executablePath stringByDeletingLastPathComponent] pathExtension];

    // Only load Shadow for applications in /var. Mirror Core.m sandbox logic:
    // an appex inside .app is still sandboxed app content (.app/...appex).
    BOOL isApp = [bundleType isEqualToString:@"app"];
    BOOL isAppexInApp = [bundleType isEqualToString:@"appex"] && [executablePath containsString:@".app/"];

    if(!isApp && !isAppexInApp) {
        return;
    }

    // The verification apps are their own test subjects: they install to
    // /Applications (rooted) or /var/jb/Applications (rootless) — both
    // denied below — so without these exact exceptions they cannot be hooked.
    BOOL isDetectorRunner = [bundleIdentifier hasPrefix:@"me.jjolano.shadow.test."];
    BOOL isVerificationApp = [bundleIdentifier isEqualToString:@"me.jjolano.shadow.harness"]
        || [bundleIdentifier isEqualToString:@"me.jjolano.dyldprobe"]
        || isDetectorRunner;

    // Platform binaries, loaders and the jbroot itself stay unhooked:
    // stability (no detector surface there) + SpringBoard excluded above for
    // the same reason. Verification apps bypass for on-device testing.
    if(!isVerificationApp && ([executablePath hasPrefix:@"/Applications"]
    || [executablePath hasPrefix:@"/System"]
    || [executablePath hasPrefix:@"/private/preboot"]
    || [executablePath hasPrefix:@"/var/jb"])) {
        return;
    }

    // Don't load in certain apps
    if([bundleIdentifier hasPrefix:@"com.opa334"]
    || [bundleIdentifier hasPrefix:@"org.coolstar"]
    || [bundleIdentifier hasPrefix:@"science.xnu"]
    || [bundleIdentifier hasPrefix:@"com.apple"]
    || [bundleIdentifier hasPrefix:@"com.samiiau.loader"]
    || [bundleIdentifier hasPrefix:@"com.llsc12.palera1nLoader"]) {
        return;
    }

    NSLog(@"loaded in app");

    // Load preferences (Foundation-only probe; the payload reads full prefs).
    if(kCFCoreFoundationVersionNumber >= kCFCoreFoundationVersionNumber_iOS_11_0) {
        libSandy_applyProfile("ShadowSettings");
    }

    // No per-app enable gate here on purpose: the payload decides coverage
    // itself (full hook set when the app is enabled, always-on dyld self-hide
    // when disabled). An injected-but-disabled Shadow must not sit visible in
    // the image list, so the stub always loads the payload past the platform
    // gates above.

    // Load the payload (ShadowCore.dylib) from its fixed install path:
    // /usr/lib, prefixed by the package scheme (rootless/roothide stage
    // under /var/jb). The payload is NOT a DynamicLibraries tweak — it must
    // load only through this gated dlopen, never through the runtime's own
    // injection. On failure: log and return, never crash.
    NSString* payloadPath = [@THEOS_PACKAGE_INSTALL_PREFIX stringByAppendingString:@"/usr/lib/ShadowCore.dylib"];

    if(!dlopen([payloadPath UTF8String], RTLD_NOW)) {
        // roothide: @THEOS_PACKAGE_INSTALL_PREFIX bakes the rootless "/var/jb",
        // which does not exist here (the bootstrap lives in a randomized
        // jbroot), so the load above fails and ShadowCore never comes up —
        // Shadow then hides nothing in any app. Retry through the same
        // @loader_path/.jbroot seam our install-names already resolve, so the
        // payload loads from <jbroot>/usr/lib on roothide while rootless/rootful
        // keep succeeding on the first dlopen and never reach this fallback.
        if(!dlopen("@loader_path/.jbroot/usr/lib/ShadowCore.dylib", RTLD_NOW)) {
            NSLog(@"[Shadow] payload load failed: %s", dlerror());
        }
    }
}
