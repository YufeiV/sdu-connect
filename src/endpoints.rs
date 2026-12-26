//! Protocol paths recovered from `libsangforsdk.so` strings and the decompiled
//! React Native bridge. They are kept as constants so callers can build newer
//! or legacy flows without duplicating spelling.

pub mod passport {
    pub const AUTH_CONFIG: &str = "/passport/v1/public/authConfig";
    pub const AUTH_PSW: &str = "/passport/v1/auth/psw";
    pub const AUTH_SMS: &str = "/passport/v1/auth/sms";
    pub const AUTH_SMS_CHECK_CODE: &str = "/passport/v1/auth/smsCheckCode";
    pub const AUTH_TOKEN: &str = "/passport/v1/auth/token";
    pub const AUTH_CHALLENGE: &str = "/passport/v1/auth/challenge";
    pub const AUTH_CHECK: &str = "/passport/v1/auth/authCheck";
    pub const AUTH_ACCESS_CHECK: &str = "/passport/v1/auth/accessCheck";
    pub const AUTH_BIND_DEVICE: &str = "/passport/v1/auth/bindAuthDevice";
    pub const AUTH_CHECK_GOV_DING_SIGN: &str = "/passport/v1/auth/checkGovDingSign";
    pub const AUTH_DINGTALK: &str = "/passport/v1/auth/dingtalk";
    pub const AUTH_GOV_DINGTALK: &str = "/passport/v1/auth/govDingtalk";
    pub const AUTH_QY_WECHAT: &str = "/passport/v1/auth/qywechat";
    pub const AUTH_SANGFOR_ID: &str = "/passport/v1/auth/sangforId";
    pub const AUTH_MODIFY_PWD: &str = "/passport/v1/auth/modifyPwd";
    pub const AUTH_PASSPORT_TOKEN_ONLINE: &str = "/passport/v1/auth/passportTokenOnline";
    pub const AUTH_PASSPORT_TOKEN_VERIFY: &str = "/passport/v1/auth/passportTokenVerify";
    pub const PUBLIC_CHECK_CODE: &str = "/passport/v1/public/checkCode";
    pub const PUBLIC_SEND_SMS: &str = "/passport/v1/public/sendSms";
    pub const PUBLIC_PHONE_NUMBER: &str = "/passport/v1/public/phoneNumber";
    pub const PUBLIC_SPA_CONFIG: &str = "/passport/v1/public/spaConfig";
    pub const PUBLIC_TICKET_EXCHANGE: &str = "/passport/v1/public/ticketExchange";
    pub const PUBLIC_RESET_PWD: &str = "/passport/v1/public/resetPsw";
    pub const PUBLIC_WEAK_PWD: &str = "/passport/v1/public/weakpwd";
    pub const SECURITY_QUERY_DEVICE: &str = "/passport/v1/security/queryDevice";
    pub const SECURITY_TRUST_DEVICE: &str = "/passport/v1/security/trustDevice";
    pub const SECURITY_UNTRUST_DEVICE: &str = "/passport/v1/security/untrustDevice";
    pub const USER_GET_SDP_TOKEN: &str = "/passport/v1/user/getSdpToken";
    pub const USER_LOGOUT: &str = "/passport/v1/user/logout";
    pub const USER_ONLINE_INFO: &str = "/passport/v1/user/onlineInfo";
    pub const USER_PRE_ENHANCED_AUTH: &str = "/passport/v1/user/preEnhancedAuth";
    pub const USER_PSW_STRATEGY: &str = "/passport/v1/user/pswStrategy";
    pub const USER_QR_CONFIRM_LOGIN: &str = "/passport/v1/user/qrcodeConfirmLogin";
    pub const USER_QR_VERIFICATION: &str = "/passport/v1/user/qrcodeVerification";
}

pub mod controller {
    pub const PUBLIC_ANTI_MITM_REQUEST: &str = "/controller/v1/public/antiMITMRequest";
    pub const PUBLIC_ENDPOINT_STRATEGY: &str = "/controller/v1/public/endpointStrategy";
    pub const PUBLIC_EVENTS: &str = "/controller/v1/public/events";
    pub const PUBLIC_POLICY_INFO: &str = "/controller/v1/public/policyInfo";
    pub const PUBLIC_REPORT_ENV: &str = "/controller/v1/public/reportEnv";
    pub const USER_APP_LIST: &str = "/controller/v1/user/appList";
    pub const USER_APP_PROCESS_RULES: &str = "/controller/v1/user/appProcessRules";
    pub const USER_CLIENT_RESOURCE: &str = "/controller/v1/user/clientResource";
    pub const USER_SPA_CONFIG: &str = "/controller/v1/user/spaConfig";
    pub const USER_UPLOAD_CLIENT_LOG: &str = "/controller/v1/user/uploadClientLog";
    pub const USER_REPORT_ENV: &str = "/controller/v1/user/reportEnv";
}

pub mod legacy_svpn {
    pub const LOGIN_PSW: &str = "/por/login_psw.csp";
    pub const LOGIN_SMS: &str = "/por/login_sms.csp";
    pub const LOGIN_SMS1: &str = "/por/login_sms1.csp";
    pub const LOGIN_TOKEN: &str = "/por/login_token.csp";
    pub const LOGIN_CERT: &str = "/por/login_cert.csp";
    pub const LOGIN_RADIUS: &str = "/por/login_radius.csp";
    pub const LOGIN_TICKET: &str = "/por/login_ticket.csp";
    pub const LOGIN_SID: &str = "/por/login_sid.csp";
    pub const LOGIN_AUTH: &str = "/por/login_auth.csp";
    pub const LOGOUT: &str = "/por/logout.csp";
    pub const RAND_CODE: &str = "/por/rand_code.csp";
    pub const POST_SMS: &str = "/por/post_sms.csp";
    pub const CONFIG: &str = "/por/conf.csp";
    pub const APP_LIST: &str = "/por/applist.csp";
    pub const RCLIST: &str = "/por/rclist.csp";
    pub const TIME_QUERY: &str = "/por/timequery.csp";
    pub const SUBMIT_HID: &str = "/por/submithid.csp";
    pub const HARD_ID: &str = "/por/hardid.csp";
    pub const MOBILE_SSO_LIST: &str = "/por/mobile_sso_list.csp";
    pub const CHANGE_PWD: &str = "/por/changepwd.csp";
    pub const PER_INFO: &str = "/por/perinfo.csp";
}

/// Auth types recovered from `libsangforsdk.so` and the React Native bundle.
pub mod auth_types {
    pub const PASSWORD: &str = "auth/psw";
    pub const SMS: &str = "auth/sms";
    pub const TOTP: &str = "auth/totp";
    pub const RADIUS: &str = "auth/radius";
    pub const CHALLENGE: &str = "auth/challenge";
    pub const TOKEN: &str = "auth/token";
    pub const AUTH_CHECK: &str = "auth/authCheck";
    pub const ACCESS_CHECK: &str = "auth/accessCheck";
    pub const BIND_DEVICE: &str = "auth/bindAuthDevice";
    pub const PRE_ENHANCED: &str = "auth/preEnhancedAuth";
    pub const ENHANCED_CONFIRM: &str = "auth/enhancedConfirm";
    pub const ENHANCED_DONE: &str = "auth/enhancedDone";
}
