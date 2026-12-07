//! 帧编解码与对端鉴权的单元测试（不依赖 Windows API，在 macOS 上运行）。

use rf_proto::frame::{
    decode_frame_payload, decode_request, decode_response, encode_frame, encode_request,
    encode_response, FrameDecoder, FrameError, LENGTH_PREFIX_BYTES, MAX_FRAME_BYTES,
};
use rf_proto::peer_auth::{
    authorize_peer, identity_is_trusted, integrity_rid_from_sid_bytes, IntegrityLevel,
    PeerIdentity, PeerRejection, Sid,
};
use rf_proto::{GuardianIPCCommand, GuardianIPCRequest, GuardianIPCResponse, GuardianState};

const AUTHORIZED: &str = "S-1-5-21-3623811015-3361044348-30300820-1013";
const OTHER_USER: &str = "S-1-5-21-3623811015-3361044348-30300820-1014";

// ---------------------------------------------------------------------------
// 帧
// ---------------------------------------------------------------------------

#[test]
fn frame_is_little_endian_length_plus_payload() {
    let payload = br#"{"a":1}"#;
    let frame = encode_frame(payload).unwrap();
    assert_eq!(&frame[..LENGTH_PREFIX_BYTES], &[7, 0, 0, 0]);
    assert_eq!(&frame[LENGTH_PREFIX_BYTES..], payload);
    assert_eq!(decode_frame_payload(&frame).unwrap(), payload.as_slice());
}

#[test]
fn frame_handles_multibyte_utf8_and_length_in_bytes() {
    let payload = "围栏".as_bytes();
    assert_eq!(payload.len(), 6);
    let frame = encode_frame(payload).unwrap();
    assert_eq!(&frame[..4], &[6, 0, 0, 0]);
    assert_eq!(decode_frame_payload(&frame).unwrap(), payload);
}

#[test]
fn frame_rejects_payload_over_one_mib() {
    let too_big = vec![b'a'; MAX_FRAME_BYTES + 1];
    assert_eq!(
        encode_frame(&too_big),
        Err(FrameError::TooLarge {
            announced: (MAX_FRAME_BYTES + 1) as u32,
            limit: MAX_FRAME_BYTES as u32
        })
    );
    let at_limit = vec![b'a'; MAX_FRAME_BYTES];
    assert_eq!(
        encode_frame(&at_limit).unwrap().len(),
        MAX_FRAME_BYTES + LENGTH_PREFIX_BYTES
    );
}

#[test]
fn frame_rejects_oversized_or_zero_announced_length() {
    let mut evil = Vec::new();
    evil.extend_from_slice(&(MAX_FRAME_BYTES as u32 + 1).to_le_bytes());
    evil.extend_from_slice(&[b'x'; 16]);
    assert!(matches!(
        decode_frame_payload(&evil),
        Err(FrameError::TooLarge { .. })
    ));

    let max_u32 = (u32::MAX).to_le_bytes();
    assert!(matches!(
        decode_frame_payload(&max_u32),
        Err(FrameError::TooLarge { .. })
    ));

    let zero = [0, 0, 0, 0];
    assert_eq!(decode_frame_payload(&zero), Err(FrameError::EmptyPayload));
    assert!(matches!(
        decode_frame_payload(&[0, 0]),
        Err(FrameError::Json(_))
    ));
}

#[test]
fn frame_rejects_length_mismatch_and_invalid_utf8() {
    let mut mismatched = Vec::new();
    mismatched.extend_from_slice(&5u32.to_le_bytes());
    mismatched.extend_from_slice(b"ab");
    assert!(matches!(
        decode_frame_payload(&mismatched),
        Err(FrameError::Json(_))
    ));

    // 负载字节由 decode_frame_payload 原样返回；UTF-8 校验发生在 decode_request / decode_response。
    let mut invalid_utf8 = Vec::new();
    invalid_utf8.extend_from_slice(&2u32.to_le_bytes());
    invalid_utf8.extend_from_slice(&[0xff, 0xfe]);
    assert_eq!(decode_frame_payload(&invalid_utf8).unwrap(), &[0xff, 0xfe]);
    assert!(matches!(
        decode_response(&invalid_utf8),
        Err(FrameError::InvalidUtf8)
    ));
    assert!(matches!(
        decode_request(&invalid_utf8),
        Err(FrameError::InvalidUtf8)
    ));
}

#[test]
fn request_and_response_round_trip_through_frames() {
    let request = GuardianIPCRequest::new("req-1", GuardianIPCCommand::Status);
    let decoded = decode_request(&encode_request(&request).unwrap()).unwrap();
    assert_eq!(decoded, request);

    let response =
        GuardianIPCResponse::new("req-1", true, Some(rf_proto::GuardianStatus::new()), None);
    let decoded = decode_response(&encode_response(&response).unwrap()).unwrap();
    assert_eq!(decoded, response);
    assert_eq!(decoded.status.unwrap().state, GuardianState::Paused);
}

#[test]
fn decoder_reassembles_frame_split_across_arbitrary_chunks() {
    let whole =
        encode_request(&GuardianIPCRequest::new("id", GuardianIPCCommand::FlushDNS)).unwrap();
    for split in 1..whole.len() {
        let mut decoder = FrameDecoder::new();
        decoder.push(&whole[..split]);
        // 只有在足够组成完整帧时才产出，否则必须继续等待。
        let early = decoder.next_frame().unwrap();
        if split < whole.len() {
            assert!(early.is_none(), "split {split} 不应产出帧");
        }
        decoder.push(&whole[split..]);
        let payload = decoder.next_frame().unwrap().expect("完整帧");
        assert_eq!(payload, &whole[LENGTH_PREFIX_BYTES..]);
        assert_eq!(
            decode_request(&whole).unwrap().command,
            GuardianIPCCommand::FlushDNS
        );
    }
}

#[test]
fn decoder_yields_multiple_frames_from_one_chunk() {
    let a = encode_request(&GuardianIPCRequest::new("a", GuardianIPCCommand::Status)).unwrap();
    let b = encode_request(&GuardianIPCRequest::new("b", GuardianIPCCommand::Shutdown)).unwrap();
    let mut stream = a.clone();
    stream.extend_from_slice(&b);

    let mut decoder = FrameDecoder::new();
    decoder.push(&stream);
    // next_frame 返回不含长度前缀的负载。
    assert_eq!(
        decoder.next_frame().unwrap().unwrap(),
        &a[LENGTH_PREFIX_BYTES..]
    );
    assert_eq!(
        decoder.next_frame().unwrap().unwrap(),
        &b[LENGTH_PREFIX_BYTES..]
    );
    assert_eq!(decode_request(&a).unwrap().request_id, "a");
    assert_eq!(decode_request(&b).unwrap().request_id, "b");
    assert!(decoder.next_frame().unwrap().is_none());
}

#[test]
fn decoder_latches_protocol_error_and_does_not_resync() {
    let mut decoder = FrameDecoder::new();
    decoder.push(&(MAX_FRAME_BYTES as u32 + 1).to_le_bytes());
    assert!(matches!(
        decoder.next_frame(),
        Err(FrameError::TooLarge { .. })
    ));
    // 进入失败终态：继续喂入合法数据也不恢复。
    decoder.push(&encode_frame(b"{}").unwrap());
    assert!(matches!(
        decoder.next_frame(),
        Err(FrameError::TooLarge { .. })
    ));
    assert!(decoder.next_frame().is_err());
}

#[test]
fn decoder_rejects_announced_but_empty_frame() {
    let mut decoder = FrameDecoder::new();
    decoder.push(&[0, 0, 0, 0]);
    assert_eq!(decoder.next_frame(), Err(FrameError::EmptyPayload));
}

// ---------------------------------------------------------------------------
// SID 解析
// ---------------------------------------------------------------------------

/// 授权用户的域 SID 子授权（`S-1-5-21-3623811015-3361044348-30300820-1013`）。
/// 首个子授权 21 是 `SECURITY_NT_NON_UNIQUE`（所有域/本地账户 SID 都以 `S-1-5-21` 开头）。
const DOMAIN: [u32; 5] = [21, 3623811015, 3361044348, 30300820, 1013];

fn sid_bytes(authority: u64, subs: &[u32]) -> Vec<u8> {
    // Revision=1, SubAuthorityCount, IdentifierAuthority（48 位大端，占 6 字节）。
    let mut out = vec![1u8, subs.len() as u8];
    out.extend_from_slice(&authority.to_be_bytes()[2..]);
    for sub in subs {
        out.extend_from_slice(&sub.to_le_bytes());
    }
    out
}

#[test]
fn sid_parses_and_round_trips_string_form() {
    let bytes = sid_bytes(5, &DOMAIN);
    assert_eq!(Sid::from_bytes(&bytes).unwrap().to_string_sid(), AUTHORIZED);
    // 尾部多余字节被忽略。
    assert_eq!(
        Sid::from_bytes(&[bytes.as_slice(), &[0xde, 0xad]].concat())
            .unwrap()
            .to_string_sid(),
        AUTHORIZED
    );
    // 内置账号：LocalSystem = S-1-5-18，无域前缀。
    assert_eq!(
        Sid::from_bytes(&sid_bytes(5, &[18]))
            .unwrap()
            .to_string_sid(),
        "S-1-5-18"
    );
    assert_eq!(
        Sid::from_bytes(&sid_bytes(16, &[0x2000]))
            .unwrap()
            .to_string_sid(),
        "S-1-16-8192"
    );
}

#[test]
fn sid_rejects_malformed_binary() {
    assert!(Sid::from_bytes(&[]).is_err());
    assert!(
        Sid::from_bytes(&[1, 1, 0, 0, 0, 0, 0, 5]).is_err(),
        "声明 1 个子授权但缺少数据"
    );
    assert!(
        Sid::from_bytes(&[2, 0, 0, 0, 0, 0, 0, 5]).is_err(),
        "修订版本必须是 1"
    );
    assert!(
        Sid::from_bytes(&[1, 16, 0, 0, 0, 0, 0, 5]).is_err(),
        "子授权计数越界"
    );
}

#[test]
fn integrity_rid_requires_label_authority_16() {
    assert_eq!(
        integrity_rid_from_sid_bytes(&sid_bytes(16, &[0x3000])).unwrap(),
        0x3000
    );
    assert!(
        integrity_rid_from_sid_bytes(&sid_bytes(5, &DOMAIN)).is_err(),
        "普通用户 SID 不是完整性标签"
    );
    assert!(integrity_rid_from_sid_bytes(&sid_bytes(16, &[])).is_err());
    assert_eq!(IntegrityLevel::from_rid(0x2000), IntegrityLevel::Medium);
    assert_eq!(
        IntegrityLevel::from_rid(0x2500),
        IntegrityLevel::Unknown(0x2500)
    );
}

// ---------------------------------------------------------------------------
// 对端鉴权
// ---------------------------------------------------------------------------

#[test]
fn trusted_user_at_medium_integrity_is_accepted() {
    let ok = identity_with(AUTHORIZED, Some(0x2000));
    assert_eq!(identity_is_trusted(&ok, AUTHORIZED), Ok(()));
    for rid in [0x3000, 0x4000, 0x5000] {
        assert_eq!(
            identity_is_trusted(&identity_with(AUTHORIZED, Some(rid)), AUTHORIZED),
            Ok(())
        );
    }
}

#[test]
fn other_user_is_rejected() {
    let other = identity_with(OTHER_USER, Some(0x2000));
    assert_eq!(
        identity_is_trusted(&other, AUTHORIZED),
        Err(PeerRejection::UserMismatch {
            peer: OTHER_USER.into(),
            authorized: AUTHORIZED.into()
        })
    );
    // 即使 SID 仅差最后一个子授权也不放行。
    let near_miss =
        Sid::from_bytes(&sid_bytes(5, &[21, 3623811015, 3361044348, 30300820, 1012])).unwrap();
    let mut near = identity_with(AUTHORIZED, Some(0x2000));
    near.user_sid = near_miss;
    assert!(identity_is_trusted(&near, AUTHORIZED).is_err());
}

#[test]
fn low_or_missing_integrity_is_rejected() {
    for integrity in [Some(0x0000), Some(0x1000), None] {
        let low = identity_with(AUTHORIZED, integrity);
        assert_eq!(
            identity_is_trusted(&low, AUTHORIZED),
            Err(PeerRejection::IntegrityTooLow)
        );
    }
}

#[test]
fn app_container_is_rejected() {
    let mut sandboxed = identity_with(AUTHORIZED, Some(0x2000));
    sandboxed.is_app_container = true;
    assert_eq!(
        identity_is_trusted(&sandboxed, AUTHORIZED),
        Err(PeerRejection::AppContainer)
    );
}

#[test]
fn authorize_requires_both_samples_and_their_agreement() {
    let via_process = identity_with(AUTHORIZED, Some(0x2000));
    let mut via_impersonation = identity_with(AUTHORIZED, Some(0x2000));
    via_impersonation.pid = None; // 模拟令牌样本不含 PID。

    assert_eq!(
        authorize_peer(&via_process, Some(&via_impersonation), AUTHORIZED),
        Ok(())
    );

    // 第二份样本属于另一个用户：拒绝。
    let mut rogue = via_impersonation.clone();
    rogue.user_sid =
        Sid::from_bytes(&sid_bytes(5, &[21, 3623811015, 3361044348, 30300820, 1014])).unwrap();
    assert!(matches!(
        authorize_peer(&via_process, Some(&rogue), AUTHORIZED),
        Err(PeerRejection::UserMismatch { .. })
    ));

    // 两份样本会话不同：拒绝。
    let mut other_session = via_impersonation.clone();
    other_session.session_id = 3;
    assert_eq!(
        authorize_peer(&via_process, Some(&other_session), AUTHORIZED),
        Err(PeerRejection::SampleMismatch)
    );

    // 第一份样本不可信：即便第二份可信也拒绝。
    let low = identity_with(AUTHORIZED, Some(0x1000));
    assert_eq!(
        authorize_peer(&low, Some(&via_impersonation), AUTHORIZED),
        Err(PeerRejection::IntegrityTooLow)
    );
}

fn identity_with(user: &str, integrity: Option<u32>) -> PeerIdentity {
    // `S-1-5-21-...`：跳过 "S"、"1"（修订版本）、"5"（授权值），其余均为子授权。
    let sub: Vec<u32> = user
        .split('-')
        .skip(3)
        .map(|s| s.parse().unwrap())
        .collect();
    let authority: u64 = user.split('-').nth(2).unwrap().parse().unwrap();
    PeerIdentity {
        pid: Some(4242),
        user_sid: Sid::from_bytes(&sid_bytes(authority, &sub)).unwrap(),
        integrity_rid: integrity,
        session_id: 1,
        is_app_container: false,
    }
}
