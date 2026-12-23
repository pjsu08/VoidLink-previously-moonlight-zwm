//
//  DirectMouseUDPSender.h
//  VoidLink
//
//  Low-latency Tailscale UDP sidechannel sender for physical GCMouse input
//  (protocol v1, 24-byte packed little-endian packets matching voidmouse-hostd).
//

#import <Foundation/Foundation.h>
#import <stdint.h>

NS_ASSUME_NONNULL_BEGIN

// Wire protocol v1 button bitmask (must match host-daemon/src/protocol.rs)
static const uint8_t DIRECT_MOUSE_BTN_LEFT   = 0x01;
static const uint8_t DIRECT_MOUSE_BTN_RIGHT  = 0x02;
static const uint8_t DIRECT_MOUSE_BTN_MIDDLE = 0x04;
static const uint8_t DIRECT_MOUSE_BTN_X1     = 0x08;
static const uint8_t DIRECT_MOUSE_BTN_X2     = 0x10;

static NSString * const kDirectMouseUdpEnabledKey      = @"directMouseUdpEnabled";
static NSString * const kDirectMouseUdpPortKey         = @"directMouseUdpPort";
static NSString * const kDirectMouseUdpHostOverrideKey = @"directMouseUdpHostOverride";
static NSString * const kDirectMouseUdpTokenKey        = @"directMouseUdpToken";
static NSString * const kDirectMouseUdpSensitivityKey  = @"directMouseUdpSensitivity";

@interface DirectMouseUDPSender : NSObject

@property (atomic, readonly) BOOL isActive;
@property (atomic, readonly) float sensitivity;
@property (atomic, readonly, copy, nullable) NSString *activeEndpoint;

+ (instancetype)shared;

/// Configures or disables the UDP sidechannel.
/// Automatically strips ports/brackets/schemes from `streamHost`.
/// If `hostOverride` is non-empty after trimming, it takes precedence.
- (void)configureWithStreamHost:(nullable NSString *)streamHost
                        enabled:(BOOL)enabled
                           port:(uint16_t)port
                   hostOverride:(nullable NSString *)hostOverride
                       tokenHex:(nullable NSString *)tokenHex
                    sensitivity:(float)sensitivity;

/// Reads persisted UserDefaults settings and configures for `streamHost`.
- (void)configureFromDefaultsWithStreamHost:(nullable NSString *)streamHost;

/// Sends a relative mouse delta packet directly on the caller thread (no main-thread hop).
- (void)sendRelativeDeltaX:(int16_t)dx deltaY:(int16_t)dy;

/// Updates the full button bitmask, sends immediately, and schedules one redundancy
/// packet after 2ms to guard against single UDP packet loss.
- (void)sendButtonBit:(uint8_t)bit pressed:(BOOL)pressed;

/// Sends a relative vertical/horizontal scroll delta packet.
- (void)sendScrollVertical:(int8_t)wheelV horizontal:(int8_t)wheelH;

/// Sends RESET_STATE packets with all buttons released and closes the UDP socket.
- (void)stopAndReleaseAll;

@end

NS_ASSUME_NONNULL_END
