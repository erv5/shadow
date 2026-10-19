#import <Shadow/Settings.h>
#import <UIKit/UIKit.h>

#import "SHDWAboutListController.h"
#import "SHDWPrefs.h"
#import "SHDWUpdatesController.h"

static NSString* const kDonateBTCAddress = @"bc1q5q0gthlagrrvguep8asm4qhmyc5a9dzxk0tx62";
static NSString* const kDonateSOLAddress = @"2on6FavqHub5G5wH6orf5LcDm9ggkYDWkVZm9M5BAf6q";
static NSString* const kDonateUSDTAddress = @"TEEecd29tBL2yRFSyh2AZtBsHRNtN1VeUd";

@implementation SHDWAboutListController

- (NSArray *)specifiers {
	if(!_specifiers) {
		_specifiers = [self loadSpecifiersFromPlistName:@"About" target:self];
		SHDWLocalizeSpecifiers(_specifiers, [NSBundle bundleForClass:[self class]], @"About");
		self.title = [self localized:@"ABOUT_TITLE"];

		// Guarded symbols on modern iOS; plain, labeled rows on iOS 9.
		for(NSDictionary* mapping in @[
			@{ @"spec": @"AboutUpdates", @"symbol": @"arrow.down.circle" },
			@{ @"spec": @"AboutGitHub", @"symbol": @"chevron.left.forwardslash.chevron.right" },
			@{ @"spec": @"AboutSponsors", @"symbol": @"heart" },
			@{ @"spec": @"AboutKofi", @"symbol": @"cup.and.saucer" },
			@{ @"spec": @"AboutReset", @"symbol": @"arrow.counterclockwise" },
			@{ @"spec": @"AboutBTC", @"symbol": @"bitcoinsign.circle" },
			@{ @"spec": @"AboutSOL", @"symbol": @"bolt.circle" },
			@{ @"spec": @"AboutUSDT", @"symbol": @"t.circle" },
		]) {
			PSSpecifier* row = [self specifierForID:mapping[@"spec"]];
			if(row) {
				UIImage* icon = SHDWSettingsSymbol(mapping[@"symbol"]);
				if(icon) {
					[row setProperty:icon forKey:@"iconImage"];
				}
			}
		}
	}

	return _specifiers;
}

- (NSString *)localized:(NSString *)key {
	return [[NSBundle bundleForClass:[self class]] localizedStringForKey:key value:key table:@"About"];
}

- (NSString *)aboutDeveloper:(id)sender {
	return @"erv5 (fork of jjolano/shadow)";
}

- (NSString *)aboutTranslator:(id)sender {
	return [[NSBundle bundleForClass:[self class]] localizedStringForKey:@"TRANSLATOR" value:@"Unknown" table:@"About"];
}

- (NSString *)aboutInstalledVersion:(id)sender {
	return SHDWInstalledVersion() ?: [self localized:@"UNKNOWN"];
}

- (void)openGitHub:(id)sender {
	[self openExternalURL:[NSURL URLWithString:@"https://github.com/erv5/shadow"]];
}

- (void)openKofi:(id)sender {
	[self openExternalURL:[NSURL URLWithString:@"https://ko-fi.com/jjolano"]];
}

- (void)copyAddress:(NSString *)address {
	[UIPasteboard generalPasteboard].string = address;
	UIAlertController* alert = [UIAlertController alertControllerWithTitle:nil message:[self localized:@"ADDRESS_COPIED"] preferredStyle:UIAlertControllerStyleAlert];
	[self presentViewController:alert animated:YES completion:nil];
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
		[alert dismissViewControllerAnimated:YES completion:nil];
	});
}

- (void)copyBTC:(id)sender {
	[self copyAddress:kDonateBTCAddress];
}

- (void)copySOL:(id)sender {
	[self copyAddress:kDonateSOLAddress];
}

- (void)copyUSDT:(id)sender {
	[self copyAddress:kDonateUSDTAddress];
}

- (void)openSponsors:(id)sender {
	[self openExternalURL:[NSURL URLWithString:@"https://github.com/sponsors/jjolano"]];
}

- (void)openExternalURL:(NSURL *)url {
	UIApplication* application = [UIApplication sharedApplication];
	if([application respondsToSelector:@selector(openURL:options:completionHandler:)]) {
		[application openURL:url options:@{} completionHandler:nil];
	} else {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
		[application openURL:url];
#pragma clang diagnostic pop
	}
}

- (void)resetSettings:(id)sender {
	// Destructive: confirm before wiping. Clear the whole persistent domain so
	// the global toggle, aggressive mode, and every per-app override drop back
	// to defaults in one atomic write.
	UIAlertController* alert = [UIAlertController alertControllerWithTitle:[self localized:@"RESET_SETTINGS"] message:[self localized:@"RESET_CONFIRM"] preferredStyle:UIAlertControllerStyleAlert];

	[alert addAction:[UIAlertAction actionWithTitle:[self localized:@"RESET_CANCEL"] style:UIAlertActionStyleCancel handler:nil]];
	[alert addAction:[UIAlertAction actionWithTitle:[self localized:@"RESET_SETTINGS"] style:UIAlertActionStyleDestructive handler:^(UIAlertAction* action) {
		[[ShadowSettings sharedInstance] reset];
		// Match the switch-flip feedback used across the panes so the wipe
		// registers as a completed state change, not a silent no-op.
		SHDWToggleHaptic();
	}]];

	[self presentViewController:alert animated:YES completion:nil];
}
@end
