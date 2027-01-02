update oidc_auth_requests set amr = array_remove(amr, 'mfa') where 'hwk' = any(amr);
update oidc_tokens set amr = array_remove(amr, 'mfa') where 'hwk' = any(amr);
update device_authorizations set amr = array_remove(amr, 'mfa') where 'hwk' = any(amr);
