//
//  DirectMouseUDPSender.m
//  VoidLink
//
//  Low-latency Tailscale UDP sidechannel sender for physical GCMouse input.
//  Pure POSIX BSD UDP socket + os_unfair_lock for zero main-thread hops.
//

#import "DirectMouseUDPSender.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <os/lock.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

static const uint16_t kDirectMouseMagic        = 0x564D; // "VM"
static const uint8_t  kDirectMouseVersion      = 1;
static const size_t   kDirectMousePacketSize   = 24;

static const uint8_t  kFlagHeartbeat           = 0x01;
static const uint8_t  kFlagButtonChange        = 0x02;
static const uint8_t  kFlagResetState          = 0x04;

static inline void write_u16_le(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v & 0xFF);
    dst[1] = (uint8_t)((v >> 8) & 0xFF);
}

static inline void write_u32_le(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFF);
    dst[1] = (uint8_t)((v >> 8) & 0xFF);
    dst[2] = (uint8_t)((v >> 16) & 0xFF);
    dst[3] = (uint8_t)((v >> 24) & 0xFF);
}

static inline void write_u64_le(uint8_t *dst, uint64_t v) {
    dst[0] = (uint8_t)(v & 0xFF);
    dst[1] = (uint8_t)((v >> 8) & 0xFF);
    dst[2] = (uint8_t)((v >> 16) & 0xFF);
    dst[3] = (uint8_t)((v >> 24) & 0xFF);
    dst[4] = (uint8_t)((v >> 32) & 0xFF);
    dst[5] = (uint8_t)((v >> 40) & 0xFF);
    dst[6] = (uint8_t)((v >> 48) & 0xFF);
    dst[7] = (uint8_t)((v >> 56) & 0xFF);
}

static uint64_t parseTokenHex(NSString *hexString) {
    if (hexString == nil) {
        return 0;
    }
    NSString *trimmed = [hexString stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if ([trimmed hasPrefix:@"0x"] || [trimmed hasPrefix:@"0X"]) {
        trimmed = [trimmed substringFromIndex:2];
    }
    if (trimmed.length == 0 || trimmed.length > 16) {
        return 0;
    }
    const char *cstr = trimmed.UTF8String;
    if (!cstr) {
        return 0;
    }
    char *endptr = NULL;
    errno = 0;
    unsigned long long parsed = strtoull(cstr, &endptr, 16);
    if (errno != 0 || endptr == cstr || *endptr != '\0') {
        return 0;
    }
    return (uint64_t)parsed;
}

static NSString *stripHostAddress(NSString *rawHost) {
    if (rawHost == nil) {
        return nil;
    }
    NSString *h = [rawHost stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (h.length == 0) {
        return nil;
    }
    // Strip URL scheme if present (e.g. "http://100.x.y.z:47989")
    NSRange schemeRange = [h rangeOfString:@"://"];
    if (schemeRange.location != NSNotFound) {
        h = [h substringFromIndex:schemeRange.location + schemeRange.length];
    }
    // Strip path suffix if any
    NSRange slashRange = [h rangeOfString:@"/"];
    if (slashRange.location != NSNotFound) {
        h = [h substringToIndex:slashRange.location];
    }
    // Bracketed IPv6 e.g. "[fd7a::1]:47989"
    if ([h hasPrefix:@"["]) {
        NSRange closeBracket = [h rangeOfString:@"]"];
        if (closeBracket.location != NSNotFound && closeBracket.location > 1) {
            return [h substringWithRange:NSMakeRange(1, closeBracket.location - 1)];
        }
        return nil;
    }
    // IPv4 or hostname with optional ":port"
    NSArray<NSString *> *parts = [h componentsSeparatedByString:@":"];
    if (parts.count == 2) {
        return parts[0];
    }
    return h;
}

@implementation DirectMouseUDPSender {
    os_unfair_lock _lock;
    int _sockFd;
    uint32_t _seq;
    uint64_t _token;
    uint8_t _buttonsMask;
    BOOL _active;
    float _sensitivity;
    NSString *_activeEndpoint;
    dispatch_queue_t _redundancyQueue;
}

+ (instancetype)shared {
    static DirectMouseUDPSender *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[DirectMouseUDPSender alloc] init];
    });
    return instance;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _lock = OS_UNFAIR_LOCK_INIT;
        _sockFd = -1;
        _seq = 0;
        _token = 0;
        _buttonsMask = 0;
        _active = NO;
        _sensitivity = 1.0f;
        dispatch_queue_attr_t attr = dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_USER_INTERACTIVE, 0);
        _redundancyQueue = dispatch_queue_create("com.voidlink.directmouse.redundancy", attr);
    }
    return self;
}

- (void)dealloc {
    [self stopAndReleaseAll];
}

- (BOOL)isActive {
    os_unfair_lock_lock(&_lock);
    BOOL value = _active && _sockFd >= 0;
    os_unfair_lock_unlock(&_lock);
    return value;
}

- (float)sensitivity {
    os_unfair_lock_lock(&_lock);
    float s = _sensitivity;
    os_unfair_lock_unlock(&_lock);
    return s;
}

- (NSString *)activeEndpoint {
    os_unfair_lock_lock(&_lock);
    NSString *ep = [_activeEndpoint copy];
    os_unfair_lock_unlock(&_lock);
    return ep;
}

- (void)sendPacketLockedWithFlags:(uint8_t)flags
                               dx:(int16_t)dx
                               dy:(int16_t)dy
                          buttons:(uint8_t)buttons
                           wheelV:(int8_t)wheelV
                           wheelH:(int8_t)wheelH {
    if (_sockFd < 0) {
        return;
    }
    uint8_t buf[kDirectMousePacketSize];
    uint32_t seq = ++_seq;

    write_u16_le(buf + 0, kDirectMouseMagic);
    buf[2] = kDirectMouseVersion;
    buf[3] = flags;
    write_u32_le(buf + 4, seq);
    write_u64_le(buf + 8, _token);
    write_u16_le(buf + 16, (uint16_t)dx);
    write_u16_le(buf + 18, (uint16_t)dy);
    buf[20] = (uint8_t)(buttons & 0x1F);
    buf[21] = (uint8_t)wheelV;
    buf[22] = (uint8_t)wheelH;
    buf[23] = 0;

    // Non-blocking send on connected UDP socket: fire-and-forget, zero allocations.
    (void)send(_sockFd, buf, sizeof(buf), MSG_DONTWAIT);
}

- (void)configureFromDefaultsWithStreamHost:(NSString *)streamHost {
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    BOOL enabled = [defaults boolForKey:kDirectMouseUdpEnabledKey];
    NSInteger portObj = [defaults objectForKey:kDirectMouseUdpPortKey] ? [defaults integerForKey:kDirectMouseUdpPortKey] : 48910;
    if (portObj < 1 || portObj > 65535) {
        portObj = 48910;
    }
    NSString *hostOverride = [defaults stringForKey:kDirectMouseUdpHostOverrideKey];
    NSString *tokenHex = [defaults stringForKey:kDirectMouseUdpTokenKey];
    float sens = [defaults objectForKey:kDirectMouseUdpSensitivityKey] ? [defaults floatForKey:kDirectMouseUdpSensitivityKey] : 1.0f;
    if (sens < 0.1f) sens = 0.1f;
    if (sens > 5.0f) sens = 5.0f;

    [self configureWithStreamHost:streamHost
                          enabled:enabled
                             port:(uint16_t)portObj
                     hostOverride:hostOverride
                         tokenHex:tokenHex
                      sensitivity:sens];
}

- (void)configureWithStreamHost:(NSString *)streamHost
                        enabled:(BOOL)enabled
                           port:(uint16_t)port
                   hostOverride:(NSString *)hostOverride
                       tokenHex:(NSString *)tokenHex
                    sensitivity:(float)sensitivity {
    [self stopAndReleaseAll];

    if (!enabled || port == 0) {
        return;
    }

    NSString *trimmedOverride = [hostOverride stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *targetHost = trimmedOverride.length > 0 ? stripHostAddress(trimmedOverride) : stripHostAddress(streamHost);
    if (targetHost.length == 0) {
        NSLog(@"[DirectMouseUDP] No target host available; disabled.");
        return;
    }

    uint64_t parsedToken = parseTokenHex(tokenHex);
    if (parsedToken == 0) {
        NSLog(@"[DirectMouseUDP] Session token is empty or invalid (16 hex chars expected); disabled.");
        return;
    }

    char portStr[16];
    snprintf(portStr, sizeof(portStr), "%u", (unsigned)port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;

    struct addrinfo *res = NULL;
    int gai = getaddrinfo(targetHost.UTF8String, portStr, &hints, &res);
    if (gai != 0 || res == NULL) {
        NSLog(@"[DirectMouseUDP] Failed to resolve %@:%u (%s)", targetHost, (unsigned)port, gai_strerror(gai));
        return;
    }

    int fd = -1;
    for (struct addrinfo *p = res; p != NULL; p = p->ai_next) {
        int candidate = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (candidate < 0) {
            continue;
        }
        // Small send buffer keeps stale packets from queuing during brief Wi-Fi stalls.
        int sndbuf = 64 * 1024;
        setsockopt(candidate, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
        int flags = fcntl(candidate, F_GETFL, 0);
        if (flags >= 0) {
            fcntl(candidate, F_SETFL, flags | O_NONBLOCK);
        }
        if (connect(candidate, p->ai_addr, p->ai_addrlen) == 0) {
            fd = candidate;
            break;
        }
        close(candidate);
    }
    freeaddrinfo(res);

    if (fd < 0) {
        NSLog(@"[DirectMouseUDP] Failed to create/connect UDP socket to %@:%u", targetHost, (unsigned)port);
        return;
    }

    os_unfair_lock_lock(&_lock);
    _sockFd = fd;
    _token = parsedToken;
    _seq = 0;
    _buttonsMask = 0;
    _sensitivity = (sensitivity >= 0.1f && sensitivity <= 5.0f) ? sensitivity : 1.0f;
    _active = YES;
    _activeEndpoint = [NSString stringWithFormat:@"%@:%u", targetHost, (unsigned)port];
    [self sendPacketLockedWithFlags:(kFlagResetState | kFlagHeartbeat) dx:0 dy:0 buttons:0 wheelV:0 wheelH:0];
    os_unfair_lock_unlock(&_lock);

    NSLog(@"[DirectMouseUDP] Active -> %@:%u (sens=%.2f)", targetHost, (unsigned)port, _sensitivity);
}

- (void)sendRelativeDeltaX:(int16_t)dx deltaY:(int16_t)dy {
    if (dx == 0 && dy == 0) {
        return;
    }
    os_unfair_lock_lock(&_lock);
    if (_active && _sockFd >= 0) {
        [self sendPacketLockedWithFlags:0 dx:dx dy:dy buttons:_buttonsMask wheelV:0 wheelH:0];
    }
    os_unfair_lock_unlock(&_lock);
}

- (void)sendButtonBit:(uint8_t)bit pressed:(BOOL)pressed {
    uint8_t expectedMask = 0;
    BOOL shouldScheduleRedundancy = NO;

    os_unfair_lock_lock(&_lock);
    if (_active && _sockFd >= 0) {
        uint8_t newMask = pressed ? (_buttonsMask | bit) : (_buttonsMask & (uint8_t)~bit);
        if (newMask != _buttonsMask) {
            _buttonsMask = newMask;
            expectedMask = newMask;
            shouldScheduleRedundancy = YES;
            [self sendPacketLockedWithFlags:kFlagButtonChange dx:0 dy:0 buttons:_buttonsMask wheelV:0 wheelH:0];
        }
    }
    os_unfair_lock_unlock(&_lock);

    if (shouldScheduleRedundancy) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_MSEC)), _redundancyQueue, ^{
            os_unfair_lock_lock(&self->_lock);
            if (self->_active && self->_sockFd >= 0 && self->_buttonsMask == expectedMask) {
                [self sendPacketLockedWithFlags:kFlagButtonChange dx:0 dy:0 buttons:self->_buttonsMask wheelV:0 wheelH:0];
            }
            os_unfair_lock_unlock(&self->_lock);
        });
    }
}

- (void)sendScrollVertical:(int8_t)wheelV horizontal:(int8_t)wheelH {
    if (wheelV == 0 && wheelH == 0) {
        return;
    }
    os_unfair_lock_lock(&_lock);
    if (_active && _sockFd >= 0) {
        [self sendPacketLockedWithFlags:0 dx:0 dy:0 buttons:_buttonsMask wheelV:wheelV wheelH:wheelH];
    }
    os_unfair_lock_unlock(&_lock);
}

- (void)stopAndReleaseAll {
    os_unfair_lock_lock(&_lock);
    if (_sockFd >= 0) {
        [self sendPacketLockedWithFlags:kFlagResetState dx:0 dy:0 buttons:0 wheelV:0 wheelH:0];
        [self sendPacketLockedWithFlags:kFlagResetState dx:0 dy:0 buttons:0 wheelV:0 wheelH:0];
        close(_sockFd);
        _sockFd = -1;
    }
    _buttonsMask = 0;
    _active = NO;
    _activeEndpoint = nil;
    os_unfair_lock_unlock(&_lock);
}

@end
