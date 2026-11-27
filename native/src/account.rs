use zeroize::Zeroizing;

#[derive(Clone)]
pub struct FirefoxAccount {
    pub(crate) auth_token: Zeroizing<String>,
}
