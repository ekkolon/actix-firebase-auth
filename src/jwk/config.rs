use crate::Error;

pub(crate) struct Project {
    pub audience: String,
    pub issuer: String,
}

impl Project {
    pub fn new(id: &str) -> crate::Result<Self> {
        if id.is_empty()
            || id.contains(['/', '?', '#'])
            || id.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(Error::InvalidProjectId);
        }

        Ok(Self {
            audience: id.to_owned(),
            issuer: format!("https://securetoken.google.com/{id}"),
        })
    }
}
