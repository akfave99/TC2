#import <Cocoa/Cocoa.h>
#include <Python.h>

int main(void) {
    @autoreleasepool {
        NSBundle *bundle = NSBundle.mainBundle;
        NSString *root = bundle.bundlePath.stringByDeletingLastPathComponent;
        NSString *python = [root stringByAppendingPathComponent:@".venv/bin/python"];
        NSString *script = [bundle pathForResource:@"TC2" ofType:@"py"];
        if (!script || ![NSFileManager.defaultManager isExecutableFileAtPath:python]) {
            NSAlert *alert = [NSAlert new];
            alert.messageText = @"TC2 setup is missing";
            alert.informativeText = @"Keep TC2.app beside its .venv and .tools folders. See README.md for setup.";
            [alert runModal];
            return 1;
        }
        char *args[] = {(char *)python.fileSystemRepresentation, "-I", "-B", (char *)script.fileSystemRepresentation, NULL};
        return Py_BytesMain(4,args);
    }
}
