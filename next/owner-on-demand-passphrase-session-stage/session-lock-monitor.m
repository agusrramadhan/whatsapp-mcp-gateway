// Candidate monitoring only. Emits heartbeat states; never prints usernames,
// session details, key material, or private data. Lock DNC names are macOS
// implementation details; lock fixture is mandatory and live lock test pending.
#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
static BOOL inactive=NO, sleeping=NO, screenAsleep=NO, locked=NO;
static void report(void){
 CFDictionaryRef raw=CGSessionCopyCurrentDictionary();
 if(!raw){puts("blocked");fflush(stdout);return;}
 NSDictionary *d=CFBridgingRelease(raw);
 id on=d[(__bridge NSString*)kCGSessionOnConsoleKey],logged=d[(__bridge NSString*)kCGSessionLoginDoneKey];
 id lock=d[@"CGSSessionScreenIsLocked"];
 BOOL allow=![lock respondsToSelector:@selector(boolValue)]||![lock boolValue];
 puts(!inactive&&!sleeping&&!screenAsleep&&!locked&&[on boolValue]&&[logged boolValue]&&allow?"active":"blocked");fflush(stdout);
}
int main(int argc,const char **argv){@autoreleasepool{
 NSNotificationCenter *w=NSWorkspace.sharedWorkspace.notificationCenter;
 NSDistributedNotificationCenter *d=NSDistributedNotificationCenter.defaultCenter;
 [w addObserverForName:NSWorkspaceSessionDidResignActiveNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(__unused NSNotification *n){inactive=YES;report();}];
 [w addObserverForName:NSWorkspaceSessionDidBecomeActiveNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(__unused NSNotification *n){inactive=NO;report();}];
 [w addObserverForName:NSWorkspaceWillSleepNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(__unused NSNotification *n){sleeping=YES;report();}];
 [w addObserverForName:NSWorkspaceDidWakeNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(__unused NSNotification *n){sleeping=NO;report();}];
 [w addObserverForName:NSWorkspaceScreensDidSleepNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(__unused NSNotification *n){screenAsleep=YES;report();}];
 [w addObserverForName:NSWorkspaceScreensDidWakeNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(__unused NSNotification *n){screenAsleep=NO;report();}];
 [d addObserverForName:@"com.apple.screenIsLocked" object:nil queue:NSOperationQueue.mainQueue usingBlock:^(__unused NSNotification *n){locked=YES;report();}];
 [d addObserverForName:@"com.apple.screenIsUnlocked" object:nil queue:NSOperationQueue.mainQueue usingBlock:^(__unused NSNotification *n){locked=NO;report();}];
 report();[NSTimer scheduledTimerWithTimeInterval:0.5 repeats:YES block:^(__unused NSTimer *t){report();}];
 [[NSRunLoop currentRunLoop] run];
 return 0;
}}
