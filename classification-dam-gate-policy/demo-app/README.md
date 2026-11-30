# Clinic demo front end

Zero-dependency Node app (>= 20) that shows the same SOQL query returned to different callers.
The server logs in to Keycloak as each persona, calls the Flex Gateway MCP route with the JWT, and the
page renders what `classification-dam-gate-policy` let through, next to the DAM protections applied.
See `../README.md` ("Live demo") for the gateway side.

```
GATEWAY_URL=https://<gateway>/hc/sobject-all/ \
KC_TOKEN_URL=https://<keycloak>/realms/clinic/protocol/openid-connect/token \
npm start            # http://localhost:3000
```

Optional: `KC_CLIENT` (clinic-app), `KC_PASSWORD` (demo1234, a dummy demo realm), `PERSONAS`, `QUERY`, `PORT`, and `ANTHROPIC_API_KEY` (+ `ANTHROPIC_MODEL`): when set, the assistant replies in the three-act story are written by Claude from the real tool result; otherwise a scripted reply built from the same data is shown, and labelled as such. Never commit the key; set it with `heroku config:set`.
The "forged header" checkbox sends `x-dam-user-groups` as Gina to show the gateway ignoring it.

Deployed (Heroku team `data-se`, space `data-se-internal`, app `clinic-dam-demo`):
https://clinic-dam-demo-b5a1069600ed.magnolia-virginia.herokuapp-internal.com/ (internal space: company SSO login, corporate network/VPN only).

Deploy your own: `heroku create --team <team> --space <space> && heroku config:set GATEWAY_URL=... KC_TOKEN_URL=... && git subtree push --prefix <path>/demo-app heroku main`.
The password grant is for the dummy demo realm only; a real app would use the authorization-code flow.
