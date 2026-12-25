#pragma once

#include "airplay_aac.h"
#include "airplay_alac.h"
#include "airplay_crypto.h"
#include "airplay_curve25519.h"
#include "airplay_hap_crypto.h"
#include "airplay_packet_queue.h"
#include "airplay_mrp.h"
#include "airplay_ptp.h"
#include "airplay_types.h"

#include <atomic>
#include <cstddef>
#include <cstdint>

namespace airplay {

class Tlv8Writer;

class SrpServer;

/// Network access for the receiver. SocketRunner implements it with BSD sockets; implement it yourself for
/// other network stacks.
class Transport {
 public:
  virtual ~Transport() = default;
  /// Sends RTSP data on a connection. Returns false if the connection failed.
  virtual bool send(uint8_t connection, const uint8_t *data, size_t length) = 0;
  /// Closes a connection on behalf of the receiver. Do not call Receiver::connection_closed() for it.
  virtual void close(uint8_t connection) = 0;
  /// Whether send() would take some data now without waiting; checked before data that can wait (a cover for a
  /// controller)
  virtual bool can_send(uint8_t /*connection*/) { return true; }
  /// Opens the three UDP sockets of a session on free ports. Fills `ports`, indexed by UdpChannel.
  virtual bool open_udp(uint16_t *ports) = 0;
  virtual void close_udp() = 0;
  virtual void send_udp(UdpChannel channel, const Endpoint &to, const uint8_t *data, size_t length) = 0;
  /// Stops or resumes reading a connection, so that a sender that sends audio ahead waits while the receiver's
  /// buffer is full. Without it the receiver drops what does not fit.
  virtual void pause_receiving(uint8_t /*connection*/, bool /*paused*/) {}
  /// Opens UDP ports 319 and 320 for PTP and joins its multicast group 224.0.1.129, and hands what arrives to
  /// Receiver::ptp_packet(). Only for ReceiverConfig::ptp; without it senders that need PTP (macOS) are turned down.
  virtual bool open_ptp() { return false; }
  /// Sends from PTP port 320 (`general`) or 319
  virtual void send_ptp(bool /*general*/, const Endpoint & /*to*/, const uint8_t * /*data*/, size_t /*length*/) {}
};

/// Audio output. Must not block.
class AudioSink {
 public:
  virtual ~AudioSink() = default;
  /// Takes interleaved 16-bit stereo frames at 44.1 kHz. Returns how many frames were accepted; the rest is
  /// offered again later.
  virtual size_t write(const int16_t *samples, size_t frames) = 0;
};

/// Playback commands for an AirPlay 2 sender (Receiver::request_sender_command)
enum class SenderCommand : uint8_t {
  SENDER_COMMAND_PLAY = 0,
  SENDER_COMMAND_PAUSE,
  SENDER_COMMAND_PLAY_PAUSE,
  SENDER_COMMAND_NEXT,
  SENDER_COMMAND_PREVIOUS,
};

/// Cover art data that may still arrive after Listener::artwork_room() fell below it: the receiver's request
/// buffer and one read of the transport (at most 2 KB)
inline constexpr size_t ARTWORK_RESERVE = 6 * 1024;

/// The devices paired through the Home app, to keep across restarts (Receiver::homekit_pairings(),
/// Receiver::set_homekit_pairings()). Plain data that can be stored as it is.
struct HomeKitPairings {
  static constexpr size_t MAX_CONTROLLERS = 8;
  static constexpr size_t ID_SIZE = 64;  // A controller's pairing identifier, usually a UUID
  struct Controller {
    char id[ID_SIZE];  // Empty when the entry is free
    uint8_t public_key[ED25519_PUBLIC_KEY_SIZE];
    uint8_t permissions;
  };
  /// Who may play, as set in the Home app (POST /configure): with ACCESS_CONTROL_HOME only the devices of people
  /// sharing the Home. A bool before v0.6, whose true reads as ACCESS_CONTROL_NETWORK.
  enum AccessControl : uint8_t { ACCESS_CONTROL_OFF = 0, ACCESS_CONTROL_NETWORK = 1, ACCESS_CONTROL_HOME = 2 };
  uint8_t access_control;
  Controller controllers[MAX_CONTROLLERS];
  /// "Require password" in the Home app (empty for none): senders pair with it instead of the fixed PIN, AirPlay 1
  /// senders log in with it. Added in v0.8; stored pairings of v0.7 and before lack it (and are shorter).
  static constexpr size_t PASSWORD_SIZE = 65;
  char password[PASSWORD_SIZE];
};

/// Events of the receiver. Called on the thread that drives the receiver.
class Listener {
 public:
  virtual ~Listener() = default;
  virtual void on_session_state(SessionState /*state*/) {}
  /// Volume from the sender's slider, 0 to 1
  virtual void on_volume(float /*volume*/) {}
  virtual void on_mute(bool /*muted*/) {}
  virtual void on_metadata(const Metadata & /*metadata*/) {}
  /// Cover art of the current track (config.artwork). It arrives in pieces: on_artwork_begin(), then
  /// on_artwork_data() until `size` bytes have been passed, then on_artwork_end(). Return false from
  /// on_artwork_begin() to skip the image, e.g. when it is too large.
  virtual bool on_artwork_begin(ArtworkFormat /*format*/, size_t /*size*/) { return false; }
  virtual void on_artwork_data(const uint8_t * /*data*/, size_t /*length*/) {}
  /// @brief Free space for cover art data, so that an image can be decoded while it arrives through a small buffer.
  ///
  /// While this is below ARTWORK_RESERVE, the receiver stops reading the sender's connection; up to ARTWORK_RESERVE
  /// bytes may still be passed after that. Reading resumes once there is room again, which poll() checks. Other
  /// requests of the sender wait meanwhile. The default takes any amount.
  virtual size_t artwork_room() { return SIZE_MAX; }
  /// @param complete false if the session ended before the whole image arrived
  virtual void on_artwork_end(bool /*complete*/) {}
  /// The current track has no cover art, or the session ended
  virtual void on_artwork_clear() {}
  /// Position and length of the current track (config.progress), sent at the start of a track and after seeking.
  /// The position then advances in real time while the session plays.
  virtual void on_progress(const Progress & /*progress*/) {}
  /// The sender's remote control details, see dacp.h. Reported in every session that has them, and again when
  /// they change.
  virtual void on_remote_target(const RemoteTarget & /*target*/) {}
  /// The AirPlay 2 sender does not answer on its event connection (Music Assistant): request_sender_volume() and
  /// request_sender_command() fail from now on, and what was sent there last went nowhere. Remote control (DACP)
  /// reaches such senders.
  virtual void on_event_channel_silent() {}
  /// A controller (the Home app's tile) asks for a command that the sender cannot take on its event connection
  /// (Music Assistant): passed on another way, e.g. remote control (DACP). A play/pause key arrives as the command it
  /// stands for, play or pause. @return true if passed on
  virtual bool on_sender_command(SenderCommand /*command*/) { return false; }
  /// Name of the device that owns the session, as it calls itself (e.g. "Kitchen iPad"); empty when the sender
  /// sends none or no session is active. UTF-8, at most SENDER_NAME_SIZE - 1 bytes.
  virtual void on_sender_name(const char * /*name*/) {}
  /// The HomeKit pairings changed (pair-add, pair-remove, POST /configure): store them to keep them across restarts
  virtual void on_homekit_pairings(const HomeKitPairings & /*pairings*/) {}
  /// The status flags changed (HomeKit access control): the "flags" TXT record of _airplay._tcp and "sf" of
  /// _raop._tcp now hold this value
  virtual void on_status_flags(const char * /*flags*/) {}
  /// The group the playing sender put the receiver in changed: the "gid" and "gcgl" TXT records of _airplay._tcp
  /// now hold these values (the receiver's own identifier and "0" when not in a sender's group). While in a sender's
  /// group, _airplay._tcp also has "isGroupLeader=0", as other AirPlay 2 speakers announce it.
  virtual void on_group(const char * /*group_id*/, const char * /*contains_leader*/, bool /*in_group*/) {}
};

struct ReceiverConfig {
  /// Name shown on the sender
  const char *name{"AirPlay"};
  /// Device model announced in mDNS ("am"); must stay valid while the receiver exists
  const char *model{"airplay-cpp"};
  /// MAC address of the network interface; part of the mDNS name and of the Apple-Challenge answer
  uint8_t mac[6]{};
  /// AirPlay 2: the receiver's HomeKit key and pairing identifier come from the MAC address and this number. A
  /// different number makes it a new accessory for the Home app (0: from the MAC address alone).
  uint32_t homekit_identity{0};
  /// Jitter buffer. Synchronized playback needs the sender's latency plus a margin, about 2250 ms;
  /// smaller buffers play unsynchronized with three quarters of the buffer (at most 500 ms) of delay.
  uint32_t buffer_ms{500};
  /// How much audio synchronized playback keeps written ahead in the output. More rides out longer hold-ups of
  /// the receiving thread; the output must have room for it.
  uint32_t output_queue_ms{250};
  /// Advertise and accept track details (Listener::on_metadata)
  bool metadata{false};
  /// Advertise and accept cover art (Listener::on_artwork_begin)
  bool artwork{false};
  /// Advertise and accept the track position (Listener::on_progress)
  bool progress{false};
  /// Let controllers (the Home app's tile on an iPad, Control Center) control the AirPlay 2 sender through the
  /// receiver: relayed to senders that answer (iOS), answered by the receiver for others (macOS, Music Assistant).
  /// Takes four more connections (Receiver::connection_limit()).
  bool remote_control{true};
  /// With remote control and artwork: the receiver keeps the cover of a sender that answers no remote control
  /// (macOS, Music Assistant) for the controllers, up to this size (at most 256 KB) in `allocate` memory, in pieces of
  /// 8 KB that are kept for the next cover. 0 for none.
  size_t remote_cover_size{256 * 1024};
  /// Password senders must enter (RTSP Digest authentication); none when null. Must stay valid.
  const char *password{nullptr};
  /// Also offer AirPlay 2 (transient pairing, realtime audio with NTP timing). Needs `random`. Not offered when a
  /// password is set.
  bool airplay2{false};
  /// Fills a buffer with cryptographically secure random bytes; for AirPlay 2 pairing
  void (*random)(uint8_t *buffer, size_t length){nullptr};
  /// Optional clock in microseconds. With it, the receiver measures how long decrypting, decoding and the parts of
  /// poll() take (take_packet_timing(), take_playback_timing()).
  int64_t (*clock_us)(){nullptr};
  /// Feature bits announced for AirPlay 2, to try what senders do with other combinations; 0 for the default
  uint64_t airplay2_features{0};
  /// Also offer AirPlay 2 timing with PTP, which macOS needs (iOS then uses it too). Needs Transport::open_ptp().
  bool ptp{false};
  /// Decoder for AirPlay 2 buffered audio in AAC, which iOS uses for most apps; not offered without one. Must stay
  /// valid while the receiver exists. Buffered ALAC (Music Assistant with PTP) needs none.
  AacDecoder *aac_decoder{nullptr};
  /// Buffer for the compressed audio that buffered streams send ahead (AAC at 256 kbit/s: 32 KB per second, ALAC
  /// about three times that). The audio is decoded into the jitter buffer (buffer_ms) as that has room.
  uint32_t buffered_audio_bytes{128 * 1024};
  /// Allocator for the jitter buffer (e.g. external RAM); malloc/free when not set
  void *(*allocate)(size_t size){nullptr};
  void (*deallocate)(void *pointer){nullptr};
};

struct ReceiverStats {
  uint32_t lost_packets;  // Replaced by silence
  uint32_t late_packets;  // Arrived or were due too late
  uint32_t decode_errors;
  uint32_t resend_requests;
  uint32_t trimmed_frames;   // Single frames dropped or repeated to follow the sender's clock or the buffer level
  uint32_t silence_frames;   // Written instead of audio: for lost packets and to line playback up
  uint32_t underruns;        // Times the output ran out of audio during playback
  uint32_t longest_gap_ms;   // Longest time between two poll() calls in a session, e.g. while the thread was blocked
  uint32_t foreign_packets;  // UDP packets from another sender than the playing one, e.g. one that was set aside
  uint32_t longest_report_gap_ms;  // Longest time between two reports of played audio from the output
  bool synchronized;               // Playing on the sender's timeline
};

/// AirPlay 1 (RAOP) and, optionally, AirPlay 2 audio receiver without any I/O of its own: feed it RTSP
/// connections, UDP packets and the time, and it writes PCM to an AudioSink.
///
/// Threading: everything except the methods marked thread-safe must be called from one thread.
class Receiver {
 public:
  /// An AirPlay 2 sender's session (RTSP, event and buffered audio connections) and its second session (RTSP and
  /// event), or a second sender taking over, plus one for short requests such as GET /info: 6. Controllers
  /// (ReceiverConfig::remote_control) take two each, so with remote control 10 (connection_limit()).
  static constexpr uint8_t MAX_CONNECTIONS = 10;
  static constexpr uint8_t BASE_CONNECTIONS = 6;
  static constexpr uint16_t DEFAULT_PORT = 5000;

  Receiver(const ReceiverConfig &config, Crypto &crypto, Transport &transport, AudioSink &sink,
           Listener *listener = nullptr);
  ~Receiver();
  Receiver(const Receiver &) = delete;
  Receiver &operator=(const Receiver &) = delete;

  /// @brief Allocates the buffers. Call once before anything else.
  bool begin();

  // ===== Events from the transport =====
  void connection_opened(uint8_t connection, const Endpoint &peer, const Endpoint &local);
  void connection_closed(uint8_t connection);
  void connection_data(uint8_t connection, const uint8_t *data, size_t length, int64_t now_us);
  void udp_packet(UdpChannel channel, const uint8_t *data, size_t length, const Endpoint &from, int64_t now_us);
  /// A message on PTP port 320 (`general`) or 319, see Transport::open_ptp()
  void ptp_packet(bool general, const uint8_t *data, size_t length, uint32_t from_address, int64_t now_us);
  /// Drives timing, retransmission and playback. Call about every 10 ms during a session
  /// (needs_fast_polling()), otherwise every 100 ms or so.
  void poll(int64_t now_us);

  bool is_session_owner(uint8_t connection) const { return this->session_owner_ == connection; }
  /// Connections the transport may use at once: BASE_CONNECTIONS, MAX_CONNECTIONS with remote control
  uint8_t connection_limit() const {
    return this->config_.remote_control && this->config_.airplay2 ? MAX_CONNECTIONS : BASE_CONNECTIONS;
  }
  /// @brief Whether a connection belongs to the playing sender: its RTSP, event or buffered audio connection.
  bool is_session_connection(uint8_t connection) const;
  bool needs_fast_polling() const {
    return (this->audio_active_ && !this->audio_held_) || this->artwork_paused_ != NO_CONNECTION;
  }
  SessionState session_state() const { return this->session_state_; }
  const ReceiverStats &stats() const { return this->stats_; }

  // ===== Thread-safe =====
  /// @brief Reports audio that the output has played, e.g. from its DMA callback.
  /// @param timestamp_us When the last of these frames was played, on the clock passed to poll().
  void notify_played(uint32_t frames, int64_t timestamp_us);
  /// @brief Tells the receiver that the output pipeline was restarted and holds none of its audio any more.
  void request_output_restart() { this->output_restart_requested_.store(true, std::memory_order_release); }
  /// @brief Ends the session at the next poll(), e.g. because another source takes over the speaker.
  void request_disconnect() { this->disconnect_requested_.store(true, std::memory_order_release); }
  /// @brief Stops playing the sender's audio while its session stays, e.g. while another source has the speaker.
  /// The audio is dropped as it arrives, without decoding it. The session state still follows the sender, so that
  /// it shows when the sender pauses and plays again. Lasts across sessions until released.
  void set_audio_held(bool held) { this->hold_requested_.store(held, std::memory_order_release); }
  /// @brief Moves the AirPlay 2 sender's volume slider, e.g. after the volume was changed on the device.
  /// @param volume 0 to 1, as Listener::on_volume() reports it.
  /// @return false if the sender cannot take it this way; AirPlay 1 senders take DACP commands instead (dacp.h).
  bool request_sender_volume(float volume);
  /// @brief The device's volume, 0 to 1, offered to AirPlay 2 senders as the volume to start with: without it
  /// iOS starts at half volume after the receiver restarted.
  void set_device_volume(float volume) { this->device_volume_.store(volume, std::memory_order_relaxed); }
  /// @brief IPv4 address (network byte order) of the sender that owns the session, 0 if none; e.g. to tell a sender
  /// that comes back from another one.
  uint32_t sender_address() const { return this->sender_address_.load(std::memory_order_relaxed); }
  /// Time spent on the audio packets since the last call (with config.clock_us). Thread-safe.
  struct PacketTiming {
    uint32_t packets;
    uint32_t decrypt_us;
    uint32_t decode_us;
    uint32_t total_us;  // All of handling a packet, including the two above
  };
  PacketTiming take_packet_timing();
  /// Where poll() spends its time; needs ReceiverConfig::clock_us. Thread-safe.
  struct PlaybackTiming {
    uint32_t timers_us;  // Timers, requests to the sender and state changes before playback
    uint32_t resend_us;  // Looking for missing packets to ask for again
    uint32_t copy_us;    // Copying packets for the output, with dropped or repeated frames
    uint32_t write_us;   // AudioSink::write()
  };
  PlaybackTiming take_playback_timing();
  /// @brief Sends a playback command to the AirPlay 2 sender, as a HomePod does for its buttons.
  /// @return false if the sender cannot take it this way; AirPlay 1 senders take DACP commands instead (dacp.h).
  bool request_sender_command(SenderCommand command);

  // ===== mDNS =====
  /// @brief Instance name of the _raop._tcp service: "<MAC>@<name>".
  size_t service_instance_name(char *buffer, size_t size) const;
  /// @brief TXT records of the _raop._tcp service.
  const TxtRecord *txt_records(size_t *count) const;
  /// @brief Whether AirPlay 2 is offered: config.airplay2, with a random source and without a password.
  bool airplay2_enabled() const { return this->airplay2_; }
  /// @brief TXT records of the _airplay._tcp service, which AirPlay 2 senders look for; none if AirPlay 2 is not
  /// offered. Its instance name is config.name and its port the RTSP port.
  const TxtRecord *airplay_txt_records(size_t *count) const;
  /// Pairings made through the Home app, to store (see Listener::on_homekit_pairings())
  const HomeKitPairings &homekit_pairings() const { return this->homekit_; }
  /// Pairings stored before. Call before mDNS is set up from the TXT records: they hold the status flags.
  void set_homekit_pairings(const HomeKitPairings &pairings);
  /// Status flags as in the TXT records, e.g. "0x4". 0x80 while a password is required.
  const char *status_flags() const { return this->status_flags_; }

 protected:
  enum class Codec : uint8_t {
    NONE,
    ALAC,
    PCM,
    AAC,  // AirPlay 2 buffered audio
  };

  struct Connection {
    bool open{false};
    size_t rx_length{0};
    size_t discard_remaining{0};
    Endpoint peer{};
    Endpoint local{};
    char *buffer{nullptr};
    bool authenticated{false};
    char nonce[17]{};  // Of the password challenge
    // AirPlay 2: after pair-setup all data is encrypted in frames
    bool encrypted{false};
    bool encrypt_after_response{false};
    bool event_channel{false};  // A sender's event connection; nothing to read on it
    // Requests sent on an event connection and pieces of data that came back. Music Assistant does not answer.
    uint16_t event_requests{0};
    uint16_t event_answers{0};
    uint32_t event_first_request_ms{0};  // Of the first request while none was answered
    bool event_silent{false};
    bool audio_data{false};      // A sender's buffered audio connection
    bool remote_control{false};  // Its session only controls playback (iOS, the Home app): no audio
    bool homekit_controller{false};
    bool sender_answers_remote{false};  // Its session SETUP named iOS, which answers controllers itself
    bool remote_answered{false};        // A controller the receiver answers itself (its sender is macOS)
    uint32_t cover_wanted_stream{0};    // Asked for the cover while another controller got it: answered after
    char cover_wanted_reply[48]{};      // The identifier of that request
    // Between pair-verify M1 and M3, per connection as several devices of a Home verify at once: the receiver's and
    // the controller's ephemeral public keys and their shared secret
    bool verify_pending{false};
    uint8_t verify_keys[3 * X25519_KEY_SIZE];  // Verified with the keys of a controller paired through the Home app
    // A controller's remote control streams relayed to the playing sender (several apps of one device), 0 if free
    uint32_t relay_streams[4]{};
    uint32_t relay_latest{0};  // The one set up last, for messages that do not name theirs
    // Messages relayed for its streams: to the sender, to it, and not sent
    uint16_t relayed_to_sender{0};
    uint16_t relayed_to_controller{0};
    uint16_t relay_not_sent{0};
    uint8_t relay_target{0xff};  // Where the body of a relayed request that did not fit in the buffer goes, as it comes
    char group_id[40]{};         // The sender's group (groupUUID of its session SETUP), empty if none
    bool group_leader{false};    // groupContainsGroupLeader
    // Another AirPlay 2 session of the sender that is playing: it takes over once it sets up a stream
    bool session_pending{false};
    bool pending_recording{false};
    char sender_name[SENDER_NAME_SIZE]{};  // The device name the sender sent, empty if none
    uint16_t pending_timing_port{0};
    bool pending_ptp{false};
    uint8_t read_key[CHACHA_KEY_SIZE];
    uint8_t write_key[CHACHA_KEY_SIZE];
    uint8_t event_key[CHACHA_KEY_SIZE];       // From pair-setup, for writing on the event connection that follows
    uint8_t event_read_key[CHACHA_KEY_SIZE];  // And for reading the answers there
    uint8_t pair_secret[SHA512_SIZE];         // The pairing's shared secret, from which stream keys may be derived
    uint8_t pair_secret_length{SHA512_SIZE};  // 64 from pair-setup, 32 from pair-verify
    uint64_t read_counter{0};
    uint64_t write_counter{0};
    uint8_t *frame{nullptr};  // An incoming encrypted frame, until it is complete
    size_t frame_length{0};
    // The FairPlay setup of this connection (iTunes runs several at once), for its a=fpaeskey: the sender's first
    // message, from which the reply is made again, and its second
    bool have_fairplay_setup{false};
    uint8_t fairplay_first[FAIRPLAY_SETUP_FIRST_SIZE];
    uint8_t fairplay_second[FAIRPLAY_SETUP_P3_SIZE];
  };

  /// A response to an AirPlay 2 request
  struct Response {
    int status{200};
    const char *status_text{"OK"};
    char *headers{nullptr};  // Extra headers
    size_t headers_size{0};
    const char *content_type{nullptr};
    const uint8_t *body{nullptr};
    size_t body_length{0};
  };

  struct PacketSlot {
    uint32_t rtp;
    uint32_t missing_since_ms;  // Non-zero while the packet is missing and may be asked for again
    uint32_t last_request_ms;
    uint16_t seq;
    uint16_t frames;
    bool valid;
    int16_t samples[FRAMES_PER_PACKET * NUM_CHANNELS];
  };

  struct TimingSample {
    int64_t offset_ns;
    int64_t round_trip_ns;
  };

  static constexpr size_t RTSP_BUFFER_SIZE = 2048;
  static constexpr size_t PACKET_BUFFER_SIZE = 1600;
  static constexpr uint32_t TIMING_SAMPLE_COUNT = 8;
  static constexpr uint8_t NO_CONNECTION = 0xff;
  static constexpr size_t MAX_TXT_RECORDS = 20;
  static constexpr size_t MAX_AIRPLAY_TXT_RECORDS = 15;
  /// An encrypted frame: length, up to 1024 bytes and the tag
  static constexpr size_t HAP_FRAME_DATA_SIZE = 1024;
  static constexpr size_t HAP_FRAME_SIZE = 2 + HAP_FRAME_DATA_SIZE + POLY1305_TAG_SIZE;
  static constexpr size_t AIRPLAY2_BODY_SIZE = 1024;
  static constexpr size_t HOMEKIT_ID_SIZE = HomeKitPairings::ID_SIZE;
  using Controller = HomeKitPairings::Controller;

  /// Version announced to AirPlay 2 senders
  static constexpr char AIRPLAY2_SOURCE_VERSION[] = "366.0";

  void *allocate_(size_t size) const;
  void free_(void *pointer) const;

  // RTSP
  void process_requests_(uint8_t connection, int64_t now_us);
  /// @return false if the connection must be closed
  bool handle_request_(uint8_t connection, char *request, size_t header_length, char *body, size_t body_length,
                       int64_t now_us);
  bool handle_announce_(uint8_t connection, const char *body, size_t body_length);
  bool handle_setup_(uint8_t connection, const char *transport, char *response_headers, size_t size);
  void handle_set_parameter_(const char *content_type, const char *body, size_t body_length, uint32_t now_ms);
  /// Starts receiving cover art. `body` is null if the image is too large to buffer and arrives in pieces.
  void begin_artwork_(const char *content_type, const char *body, size_t body_length);
  void end_artwork_(bool complete);
  void resume_artwork_();
  bool add_apple_response_(uint8_t connection, const char *challenge, char *output, size_t size);
  /// @return true if the request carries the right password for the connection's challenge
  bool check_authorization_(Connection &c, const char *method, const char *request, size_t header_length);
  void handle_progress_(const char *value, uint32_t now_ms);
  void update_remote_target_(const char *dacp_id, const char *active_remote, uint32_t address);
  void close_connection_(uint8_t connection);
  /// Sends on a connection, encrypted once it is
  bool send_(uint8_t connection, const uint8_t *data, size_t length);
  /// Takes over the session for a sender
  void take_session_(uint8_t connection, const char *request, size_t header_length);
  /// Hands the session to the sender's other session on `connection`, keeping the UDP sockets
  void adopt_session_(uint8_t connection, const char *request, size_t header_length);
  /// When the session owner goes: hands the session to a waiting session of the same sender
  /// @return false if there is none
  bool promote_pending_session_(uint8_t leaving);
  void read_sender_version_(const char *request, size_t header_length);
  /// Opens the UDP sockets for a session
  bool open_udp_(uint8_t connection, uint32_t control_port, uint32_t timing_port, uint16_t *ports);

  // AirPlay 2 (airplay_receiver_ap2.cpp)
  void init_airplay2_();
  /// @return true if the request is an AirPlay 2 request and `response` is filled in
  bool handle_airplay2_request_(uint8_t connection, const char *method, const char *request, size_t header_length,
                                const char *body, size_t body_length, Response &response, int64_t now_us);
  void handle_pair_setup_(uint8_t connection, const uint8_t *body, size_t length, Response &response);
  /// pair-setup M5 of a HomeKit pairing: checks the controller's key and writes M6. @return false if it failed.
  bool finish_pair_setup_(const uint8_t *body, size_t length, Tlv8Writer &writer);
  void handle_pair_verify_(uint8_t connection, const uint8_t *body, size_t length, Response &response);
  /// pair-add, pair-remove and pair-list
  void handle_pairings_(const uint8_t *body, size_t length, Response &response);
  void handle_configure_(const uint8_t *body, size_t length, Response &response);
  /// @return the controller's entry, nullptr if unknown
  Controller *find_controller_(const uint8_t *id, size_t length);
  bool add_controller_(const uint8_t *id, size_t length, const uint8_t *public_key, uint8_t permissions);
  /// After the pairings changed: access control ends with the last admin, the status flags follow, the listener
  /// hears of it
  void homekit_changed_();
  void update_status_flags_();
  int64_t status_flags_value_() const;
  /// What AirPlay 1 senders log in with: config.password, else the Home app's; nullptr for none
  const char *password_() const {
    return this->config_.password != nullptr    ? this->config_.password
           : this->homekit_.password[0] != '\0' ? this->homekit_.password
                                                : nullptr;
  }
  /// With access for people sharing the Home only, a connection that is not theirs is refused: logs why
  bool refuse_(uint8_t connection, const char *reason);
  /// Follows the group of the session that plays (polled: the session changes in many places)
  void update_group_();
  // Remote control relay: a controller (an iPad) sends MediaRemote messages for the playing sender through the
  // receiver, as AirPlay 2 speakers relay them
  /// SETUP of a remote control stream (type 130) on a controller's connection
  void setup_relay_(uint8_t connection, int64_t control_type, const char *client_uuid, const char *client_type_uuid,
                    Response &response);
  /// @brief Sends a request with a property list on the event connection of the device at address.
  /// @param body nullptr to send only the header: the body of the given length follows on *to_connection
  bool send_event_request_(uint32_t address, uint32_t stream_id, const uint8_t *body, size_t length,
                           uint8_t *to_connection = nullptr);
  // A controller of a sender that answers no remote control (macOS, Music Assistant): the receiver answers it itself,
  // as the playing device, from what the stream tells (now playing, progress, playing or paused), and passes its
  // commands on
  /// @return true if the message was answered here instead of relayed
  bool answer_controller_(Connection &controller, uint32_t stream_id, const uint8_t *data, size_t length, bool plist);
  /// Sends one MediaRemote message (in mrp_buffer_) on a controller's stream
  bool send_to_controller_(const Connection &controller, uint32_t stream_id, size_t length);
  /// What plays now, for answering controllers (it points into the receiver's own copies)
  mrp::NowPlaying now_playing_info_() const;
  /// Position in the current track, which advances only while the session plays
  uint32_t track_position_ms_() const;
  /// Tells the controllers that are answered here what plays now
  void update_controllers_();
  void make_message_id_(char *id);
  /// A controller's stream ends (all of its streams with 0): the sender hears of it
  void end_relay_(uint8_t connection, uint32_t stream_id = 0);
  void end_relay_stream_(const Connection &c, uint32_t stream);
  /// Logs what a device answers on its event connection (verbose level only)
  void receive_event_answer_(uint8_t connection, const uint8_t *data, size_t length);
  void handle_airplay2_setup_(uint8_t connection, const char *request, size_t header_length, const uint8_t *body,
                              size_t length, Response &response, int64_t now_us);
  void build_info_(Response &response);
  /// Decrypts an encrypted connection's frames and passes the RTSP data on
  void receive_encrypted_(uint8_t connection, const uint8_t *data, size_t length, int64_t now_us);
  void pass_plain_(uint8_t connection, const uint8_t *data, size_t length, int64_t now_us);
  /// @return the length of the audio in `output`, or 0 if the packet is not authentic
  size_t decrypt_airplay2_audio_(const uint8_t *header, const uint8_t *payload, size_t length, uint8_t *output);
  // Buffered audio (airplay_receiver_ap2.cpp)
  void receive_buffered_audio_(uint8_t connection, const uint8_t *data, size_t length, uint32_t now_ms);
  /// Decodes queued audio into the jitter buffer while it has room
  void decode_buffered_audio_(int64_t now_us);
  void handle_rate_anchor_(const uint8_t *body, size_t length, int64_t now_us);
  void handle_flush_buffered_(const uint8_t *body, size_t length);
  void stop_buffered_audio_();
  void update_event_channel_ready_(uint32_t now_ms);
  void update_sender_address_();
  /// Reports the name of the session owner's device when it changed
  void update_sender_name_();
  void send_sender_requests_(uint32_t now_ms);
  void add_key_candidate_(const uint8_t *key, const char *name);
  /// @param stream_id The stream's connection ID from its setup, nullptr if it has none
  void prepare_key_candidates_(const Connection &c, const int64_t *stream_id);
  /// Sends a media remote command on the playing sender's event connection; the volume only if not below 0
  /// @return false if nothing was sent, e.g. because the sender does not answer on its event connection
  bool send_media_remote_command_(const char *value, float volume);
  /// A new stream has a timeline of its own: the previous stream's anchor and latency do not apply to it
  void forget_timeline_() {
    this->anchor_valid_ = false;
    this->sender_latency_frames_ = 0;
    this->sync_offset_count_ = 0;
    this->sync_offset_index_ = 0;
  }
  void update_receive_pause_();
  /// Takes a packet that did not decrypt with the zero key as unencrypted audio from now on
  size_t detect_plain_audio_(const uint8_t *header, const uint8_t *payload, size_t length, uint8_t *output);

  /// How the audio of an AirPlay 2 stream is encrypted
  enum class AudioEncryption : uint8_t {
    KEY,      // With audio_key_
    UNKNOWN,  // No key given: one of key_candidates_ or none, told by the first packets
    NONE,
    FAILED,  // No key fits: the audio cannot be decrypted
  };
  /// Keys tried for a realtime stream that came without one
  static constexpr size_t MAX_KEY_CANDIDATES = 4;
  struct KeyCandidate {
    uint8_t key[CHACHA_KEY_SIZE];
    const char *name;
  };
  /// @param keep_address The event connection of a sender at this address stays open (0: none)
  void end_session_(uint32_t keep_address = 0);
  /// @brief Pauses the session owner before another sender takes over.
  /// @return true if it stays connected, so that it can take over again
  bool set_aside_owner_(uint8_t connection);
  /// Starts the clock exchange over, for a sender of another device
  void restart_clock_();
  void set_session_state_(SessionState state);
  /// Leaves the paused state once the first sound after the pause is heard
  void update_resume_(int64_t now_us);
  void close_udp_();

  // Audio
  bool start_audio_(int64_t now_us);
  void stop_audio_();
  void flush_(bool have_seq, uint16_t seq);
  void reset_playback_();
  /// @param header The packet's RTP header
  void handle_audio_packet_(const uint8_t *header, const uint8_t *payload, size_t length, uint32_t now_ms);
  void handle_audio_packet_timed_(const uint8_t *header, const uint8_t *payload, size_t length, uint32_t now_ms);
  /// Diagnostics (with config.clock_us): decodes a packet many times, from internal memory and from the receiver's
  /// buffers, and logs how long it takes
  void benchmark_decoder_(const uint8_t *data, size_t length, int16_t *output);
  void handle_sync_packet_(const uint8_t *packet, size_t length, int64_t now_us);
  void handle_ptp_sync_packet_(const uint8_t *packet, size_t length);
  void update_ptp_clock_(int64_t now_us);
  /// Follows the clock that the anchor fits: near now for the audio due next, or for the anchor itself when it has
  /// just come (the audio held may be from before it). @return true if that changed.
  bool choose_ptp_clock_(int64_t now_us, bool new_anchor);
  void set_ptp_timing_(bool ptp);
  void handle_timing_reply_(const uint8_t *packet, size_t length, int64_t now_us);
  void handle_timing_request_(UdpChannel channel, const uint8_t *packet, size_t length, const Endpoint &from,
                              int64_t now_us);
  void send_timing_request_(int64_t now_us);
  void retry_resends_(uint32_t now_ms);
  /// ReceiverConfig::clock_us, or 0 without one
  int64_t clock_now_() const { return this->config_.clock_us != nullptr ? this->config_.clock_us() : 0; }
  void request_resend_(uint16_t first, uint16_t count);
  void advance_head_();
  /// Converts an RTP timestamp to the local time at which it should be heard
  bool rtp_to_local_us_(uint32_t rtp, int64_t *local_us) const;
  bool write_pending_output_(uint32_t now_ms);
  /// @param trim 0, or +1/-1 to repeat/drop one frame for clock correction
  /// @param skip Frames left out at the start of the packet
  void queue_packet_output_(const PacketSlot &slot, int32_t trim, uint32_t skip = 0);
  void queue_silence_output_();
  void playback_step_(int64_t now_us);
  bool start_playback_();
  bool synced_step_(int64_t now_us);
  bool unsynced_step_();
  /// Frames waiting in the output: written minus reported as played
  uint32_t speaker_queued_frames_() const;
  uint32_t buffered_packets_() const;

  ReceiverConfig config_;
  Crypto &crypto_;
  Transport &transport_;
  AudioSink &sink_;
  Listener *listener_;
  ALACDecoder decoder_;
  TxtRecord txt_records_[MAX_TXT_RECORDS];
  size_t txt_record_count_{0};
  char md_[8]{};  // Value of the "md" TXT record
  uint32_t nonce_counter_{0};
  uint32_t metadata_hash_{0};  // Of the last track details passed on
  // Kept across sessions: iOS starts a new session on a track change
  uint32_t track_hash_{0};             // Of the details of the current track
  uint32_t last_progress_frames_{0};   // Length of the track of the last progress
  uint32_t stale_progress_frames_{0};  // Length of the previous track until the new track's progress arrives
  uint32_t last_progress_ms_{0};       // When the last progress arrived

  // AirPlay 2
  bool airplay2_{false};
  TxtRecord airplay_txt_records_[MAX_AIRPLAY_TXT_RECORDS];
  size_t airplay_txt_record_count_{0};
  char device_id_[18]{};  // MAC as "AA:BB:CC:DD:EE:FF"
  char features_[24]{};
  uint64_t airplay2_features_{0};
  char public_key_hex_[2 * CHACHA_KEY_SIZE + 1]{};
  char pairing_id_[37]{};
  char public_session_id_[37]{};  // "psi"
  uint8_t public_key_[CHACHA_KEY_SIZE]{};
  SrpServer *srp_{nullptr};
  uint8_t pairing_connection_{0xff};  // Connection between pair-setup M1 and M3, or M5 of a HomeKit pairing
  bool pairing_transient_{true};
  // HomeKit pairing. Like shairport-sync, the pairings are kept in RAM only and pair-verify accepts controllers it
  // does not know: access is not restricted beyond what transient pairing allows.
  uint8_t accessory_secret_key_[ED25519_SECRET_KEY_SIZE]{};
  HomeKitPairings homekit_{};
  char status_flags_[12]{"0x4"};        // In the TXT records
  char password_required_[6]{"false"};  // pw in the TXT records
  // The playing sender's group, as gid and gcgl in the TXT records; the receiver's own when not in one
  char group_id_[40]{};
  char group_leader_[2]{"0"};
  bool in_group_{false};  // In a sender's group (its gid and gcgl are announced)
  uint32_t relay_next_stream_{1};
  // For answering controllers: the track and its progress as the sender last told them, and room for a message
  Metadata now_playing_{};
  // The cover kept for controllers (ReceiverConfig::remote_cover_size)
  static constexpr size_t COVER_CHUNK_SIZE = 8 * 1024;
  static constexpr size_t MAX_COVER_SIZE = 32 * COVER_CHUNK_SIZE;
  uint8_t *cover_chunks_[MAX_COVER_SIZE / COVER_CHUNK_SIZE]{};
  size_t cover_length_{0};
  size_t cover_expected_{0};
  uint32_t cover_hash_{0};
  uint16_t cover_width_{0};
  uint16_t cover_height_{0};
  bool cover_png_{false};
  bool cover_capture_{false};   // The cover that arrives is kept
  bool cover_complete_{false};  // cover_chunks_ hold a whole cover
  bool artwork_to_listener_{false};
  void artwork_data_(const uint8_t *data, size_t length);
  /// The cover for a controller's state, if one is kept
  bool cover_info_(mrp::Cover *cover, char *identifier, bool with_data) const;
  // A state with the cover to a controller, sent a piece per poll as it is large: the header and the start go at
  // once, the cover and the end of the property list after
  uint8_t cover_send_connection_{0xff};
  size_t cover_send_offset_{0};
  uint8_t cover_send_end_[64];
  size_t cover_send_end_length_{0};
  bool controllers_stale_{false};  // A state for controllers waits for a cover to go through
  uint32_t cover_send_ms_{0};      // When the last piece went
  void send_waiting_cover_();
  bool send_cover_state_(Connection &controller, uint32_t stream_id, const char *reply_to);
  void send_cover_piece_(bool all);
  uint32_t progress_position_ms_{0};
  uint32_t progress_duration_ms_{0};
  uint32_t progress_at_ms_{0};  // When it was at that position, in the time of poll_ms_
  // After a play or pause from a controller: what the controllers are shown until the sender's state follows (a Mac
  // fades out first), and since when. -1 for none.
  int8_t expected_playing_{-1};
  uint32_t expected_at_ms_{0};
  // Room for the longest titles; it goes into body_buffer_ in a property list of about 50 bytes
  uint8_t mrp_buffer_[AIRPLAY2_BODY_SIZE - 64];
  uint8_t *frames_{nullptr};           // Per connection: an incoming encrypted frame
  uint8_t *send_buffer_{nullptr};      // An outgoing encrypted frame
  uint8_t *body_buffer_{nullptr};      // Body of an AirPlay 2 response
  bool airplay2_audio_{false};         // The session's audio is encrypted with audio_key_
  bool event_channel_pending_{false};  // A sender is about to open its event connection, from this address:
  uint32_t event_channel_address_{0};
  uint8_t event_channel_source_{NO_CONNECTION};  // The connection that set up the session, with the event key
  uint32_t event_channel_since_ms_{0};
  uint32_t event_cseq_{0};
  uint32_t last_sender_volume_ms_{0};
  uint32_t restarts_{0};           // Of playback in this session
  bool late_logged_{false};        // The first late packet since playback started was logged
  bool timeline_mismatch_{false};  // The sender's sync packets do not fit its clock: they are followed instead
  bool timeline_unusable_{false};  // Not even its sync packets fit: play without synchronization
  // Offsets of the sender's clock as its last sync packets show it
  static constexpr size_t SYNC_OFFSET_COUNT = 8;
  int64_t sync_offsets_[SYNC_OFFSET_COUNT]{};
  size_t sync_offset_index_{0};
  size_t sync_offset_count_{0};
  int64_t sync_clock_offset_ns_{0};
  bool airplay2_recording_{false};  // RECORD came; streams set up afterwards start playing at once  // The session
                                    // owner is about to open its event connection
  uint8_t audio_key_[CHACHA_KEY_SIZE]{};
  AudioEncryption audio_encryption_{AudioEncryption::KEY};
  // Buffered audio
  PacketQueue buffered_queue_;
  uint8_t *buffered_storage_{nullptr};
  int16_t *aac_samples_{nullptr};  // One decoded AAC frame
  bool buffered_stream_{false};    // The session's audio stream is buffered (AAC or ALAC over TCP)
  uint32_t buffered_frames_per_packet_{AAC_FRAMES_PER_PACKET};
  bool buffered_aac_{false};      // The buffered stream is AAC, decoded by ReceiverConfig::aac_decoder
  bool buffered_playing_{false};  // Rate 1 from SETRATEANCHORTIME
  bool data_channel_pending_{false};
  bool receive_paused_{false};
  uint8_t data_connection_{0xff};
  uint16_t buffered_next_seq_{0};  // Sequence number of the next piece of decoded audio in the jitter buffer
  uint32_t flush_until_seq_{0};    // Packets before this one are dropped (24-bit sequence numbers)
  bool flush_active_{false};
  uint32_t buffered_dropped_{0};
  uint8_t session_stream_key_[CHACHA_KEY_SIZE]{};  // The last key a stream setup of the session carried
  // The last key any stream setup carried, and the sender's address; kept across sessions
  uint8_t remembered_stream_key_[CHACHA_KEY_SIZE]{};
  uint32_t remembered_key_address_{0};
  KeyCandidate key_candidates_[MAX_KEY_CANDIDATES]{};
  uint8_t key_candidate_count_{0};
  uint8_t undecryptable_packets_{0};
  uint8_t plain_packets_{0};
  bool have_session_stream_key_{false};

  // Cross-thread requests and reports
  std::atomic<uint32_t> frames_played_{0};
  std::atomic<uint32_t> played_timestamp_{0};  // Low 32 bits of the time in microseconds; 0 = none
  std::atomic<bool> output_restart_requested_{false};
  std::atomic<bool> disconnect_requested_{false};
  std::atomic<bool> hold_requested_{false};
  std::atomic<uint32_t> timed_packets_{0};
  std::atomic<uint32_t> decrypt_us_{0};
  std::atomic<uint32_t> decode_us_{0};
  std::atomic<uint32_t> packet_us_{0};
  std::atomic<uint32_t> timers_us_{0};
  std::atomic<uint32_t> resend_us_{0};
  std::atomic<uint32_t> copy_us_{0};
  std::atomic<uint32_t> write_us_{0};
  std::atomic<bool> event_channel_ready_{false};  // The playing sender has an event connection
  std::atomic<float> device_volume_{-1.0f};       // Below 0 when unknown
  std::atomic<uint32_t> sender_address_{0};
  char reported_sender_name_[SENDER_NAME_SIZE]{};
  std::atomic<float> sender_volume_request_{-1.0f};  // For the sender's slider; below 0 when none
  std::atomic<uint8_t> sender_command_requests_{0};  // Bit per SenderCommand

  // Buffers
  char *rtsp_buffers_{nullptr};
  char *extra_headers_{nullptr};  // Extra headers of a response, at the end of rtsp_buffers_
  PacketSlot *slots_{nullptr};
  uint8_t *packet_buffer_{nullptr};
  int16_t *output_buffer_{nullptr};
  uint32_t slot_count_{0};
  uint32_t fill_target_frames_{0};

  // RTSP and session
  Connection connections_[MAX_CONNECTIONS];
  uint8_t session_owner_{NO_CONNECTION};
  SessionState session_state_{SessionState::NONE};
  bool resume_pending_{false};  // Paused, but sound arrived that is not heard yet
  uint32_t resume_rtp_{0};      // The first packet with that sound
  RemoteTarget remote_target_{};
  bool airplay_muted_{false};
  float airplay_volume_{-15.0f};
  Codec codec_{Codec::NONE};
  bool encrypted_{false};
  uint8_t aes_iv_[AES_BLOCK_SIZE]{};
  bool udp_open_{false};
  uint16_t udp_ports_[NUM_UDP_CHANNELS]{};
  Endpoint client_control_{};
  Endpoint client_timing_{};
  uint16_t initial_seq_{0};
  bool have_initial_seq_{false};
  uint16_t sender_version_{0};             // From "User-Agent: AirPlay/<version>"
  bool artwork_streaming_{false};          // Passing the skipped body of the session owner's request to the listener
  uint8_t artwork_paused_{NO_CONNECTION};  // Connection not read while the listener has no room for cover art

  // Audio session
  bool audio_active_{false};
  uint32_t head_slot_{0};
  uint16_t next_seq_{0};
  uint16_t highest_seq_{0};
  uint16_t accept_from_seq_{0};
  uint16_t resend_seq_{0};
  bool have_seq_{false};
  bool held_silence_logged_{false};
  bool packets_missing_{false};  // A packet was marked missing since the last scan that found none
  bool accept_any_seq_{false};
  uint32_t last_packet_ms_{0};
  uint32_t last_resend_scan_ms_{0};
  uint32_t output_restart_ms_{0};
  bool output_restart_pending_{false};
  bool audio_held_{false};  // hold_requested_, applied in poll()
  bool playback_started_{false};
  bool output_starting_{false};
  bool start_aligned_{false};  // The first packet after the start of playback was lined up
  // Starting an empty output: silence still to write, then waiting for the output to report it
  bool kick_output_{false};
  bool waiting_for_output_{false};
  uint32_t played_at_kick_{0};
  uint32_t kick_ms_{0};  // Silence started the
                         // output; the audio is lined up once it plays
  bool synced_{false};
  bool sync_logged_{false};
  bool played_reports_missing_{false};
  size_t output_offset_{0};  // Frames of output_buffer_ already written
  size_t output_length_{0};  // Frames in output_buffer_
  uint32_t silence_pending_frames_{0};
  uint64_t frames_written_{0};
  uint32_t first_write_ms_{0};
  int32_t drift_error_{0};
  int32_t servo_error_us_{0};
  bool servo_engaged_{false};
  uint32_t trim_counter_{0};
  uint32_t last_stats_log_ms_{0};
  uint32_t last_report_us_{0};      // Timestamp of the latest report of played audio seen by poll()
  bool late_detail_logged_{false};  // A late packet was explained in the log since the last statistics
  bool alac_logged_{false};         // The kind of ALAC packets was logged for this stream
  // ALAC benchmark buffers with config.clock_us: plain heap memory, internal on the ESP32
  uint8_t *benchmark_input_{nullptr};
  int16_t *benchmark_output_{nullptr};
  uint32_t last_poll_ms_{0};
  uint32_t poll_ms_{0};  // Time of the current poll(), for what is sent from it
  bool output_dry_{false};
  ReceiverStats stats_{};

  // Clock of the sender
  TimingSample timing_samples_[TIMING_SAMPLE_COUNT]{};
  uint32_t timing_sample_count_{0};
  uint32_t timing_sample_index_{0};
  uint32_t timing_requests_sent_{0};
  uint32_t last_timing_request_ms_{0};
  int64_t clock_offset_ns_{0};
  bool clock_locked_{false};
  // PTP: the clocks seen, whether the session is timed with PTP, and the clock its timeline follows (0: grandmaster)
  PtpClocks ptp_clocks_;
  bool ptp_open_{false};
  bool ptp_timing_{false};
  uint64_t ptp_timeline_{0};
  // The clock whose time the anchor is in, when that is not the timeline's: a sender that joins a group with
  // another AirPlay 2 speaker follows that speaker's clock and sends its time, under its own clock's name
  uint64_t ptp_clock_{0};
  uint64_t ptp_clock_used_{0};  // The clock the offset came from last
  uint32_t ptp_jumps_seen_{0};  // Its jumps (PtpClocks::jumps()) already followed
  uint32_t ptp_sync_logged_{0};
  bool ptp_error_logged_{false};   // Once per session: an anchor far off the PTP clock
  bool anchor_fits_clock_{false};  // The last buffered anchor is near now on the PTP clock
  // How long before it is due buffered audio arrives, logged every few seconds
  int32_t lead_min_ms_{INT32_MAX};
  int32_t lead_max_ms_{INT32_MIN};
  uint32_t lead_log_ms_{0};
  bool anchor_valid_{false};
  uint32_t anchor_rtp_{0};
  int64_t anchor_remote_ns_{0};
  uint32_t sender_latency_frames_{0};
  uint32_t next_rtp_{0};
  bool have_next_rtp_{false};
};

}  // namespace airplay
