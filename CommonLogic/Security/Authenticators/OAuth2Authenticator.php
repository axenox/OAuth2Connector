<?php
namespace axenox\OAuth2Connector\CommonLogic\Security\Authenticators;

use exface\Core\CommonLogic\Security\Authenticators\AbstractAuthenticator;
use exface\Core\Interfaces\Security\AuthenticationTokenInterface;
use League\OAuth2\Client\Token\AccessTokenInterface;
use axenox\OAuth2Connector\CommonLogic\Security\AuthenticationToken\OAuth2RequestToken;
use exface\Core\Exceptions\Security\AuthenticationFailedError;
use axenox\OAuth2Connector\CommonLogic\Security\AuthenticationToken\OAuth2AuthenticatedToken;
use exface\Core\DataTypes\EncryptedDataType;
use League\OAuth2\Client\Token\AccessToken;
use exface\Core\CommonLogic\Security\Authenticators\Traits\CreateUserFromTokenTrait;
use exface\Core\CommonLogic\Security\Authenticators\Traits\SyncRolesWithTokenTrait;
use exface\Core\Interfaces\Security\AuthenticationProviderInterface;
use exface\Core\DataTypes\StringDataType;
use exface\Core\Formulas\GetConfig;
use exface\Core\CommonLogic\UxonObject;
use exface\Core\Factories\DataConnectionFactory;
use exface\Core\Interfaces\DataSources\DataConnectionInterface;
use exface\Core\Interfaces\Log\LoggerInterface;
use exface\Core\Exceptions\Security\AuthenticatorUserIdNotReadableWarning;

/**
 * Authenticates users via OAuth 2.0 optionally creating new workbench users automatically.
 * 
 * This is a generic OAuth authenticator. If you are looking for OAuth with a popular cloud
 * service try looking for a specific connector app first: e.g. `axenox.GoogleConnector` or
 * `axenox.Microsoft365Connector`.
 * 
 * ## Sharing OAuth2 tokens between authenticators and data connections
 * 
 * If you are using OAuth2 single-sign-on with a service (e.g. a cloud) and data sources of
 * that service at the same time, you don't want your users to need to login twice. In this
 * case you can tell your authenticator to share the token received from the OAuth2 provider
 * with the connection. It will then be stored as a private credential set for the user
 * being authenticated and the connection will be able to use it too.
 * 
 * ```
 *  {
 *      "class": "\\axenox\\OAuth2Connector\\CommonLogic\\Security\\Authenticators\\OAuth2Autenticator",
 *      "id": "SOME_UNIQUE_ID",
 *      "client_id": "client id from your OAuth provider",
 *      "client_secret": "client secret from your OAuth provider",
 *      "scopes": [
 *          "scopes_needed_for_sso",
 *          "scopes_needed_for_data_connections
 *      ],
 *      "share_token_with_connections": [
 *          "my.App.ConnectionAlias"
 *      ]
 *  }
 * 
 * ```
 * 
 * ## Examples
 * 
 * ```
 *  {
 *      "class": "\\axenox\\OAuth2Connector\\CommonLogic\\Security\\Authenticators\\OAuth2Autenticator",
 *      "id": "SOME_UNIQUE_ID",
 *      "client_id": "client id from your OAuth provider",
 *      "client_secret": "client secret from your OAuth provider",
 *      "url_authorize": "URL for the initial authorization request",
 *      "url_access_token": "URL to get the access token from",
 *      "url_resource_owner_details": "URL to fetch the owner data from",
 *      "username_resource_owner_field": "email",
 *      "create_new_users": true,
 *      "create_new_users_with_roles": [
 *          "your.App.SomeRole"
 *      ]
 *  }
 * 
 * ```
 * 
 * ## Debugging
 * 
 * Set `debug_log` to `true` in the configuration of the authenticator to get more detailed information
 * in the log. Keep in mind, that this might include sensitive personal information depending on what the
 * provider includes in its responses.
 * 
 * @author Andrej Kabachnik
 *
 */
class OAuth2Authenticator extends AbstractAuthenticator
{
    use OAuth2Trait;
    use CreateUserFromTokenTrait;
    
    private $authenticatedToken = null;
    
    private $saveTokenToConnectionsSelectors = [];
    
    /**
     * 
     * {@inheritDoc}
     * @see \exface\Core\Interfaces\Security\AuthenticationProviderInterface::authenticate()
     */
    public function authenticate(AuthenticationTokenInterface $token) : AuthenticationTokenInterface
    {
        // Perform authentication via OAuth2 provider
        $authenticatedToken = $this->exchangeOAuthToken($token);
        
        // Read the stable id of the user in the OAuth provider (e.g. `oid` in Microsoft Entra ID).
        // It is used to find the workbench user first and is saved in the user-authenticator mapping.
        $authenticatorUserId = $this->getAuthenticatorUserId($authenticatedToken->getAccessToken());
        
        // Stop here if this authenticator is disabled for the user in his user-authenticator mapping
        $this->checkAuthenticatorDisabledForUsername($authenticatedToken->getUsername(), $authenticatorUserId);
        
        // Ensure, the workbench user exists
        $user = null;
        if ($this->userExists($authenticatedToken, $authenticatorUserId) === true) {
            $user = $this->getUserFromToken($authenticatedToken, $authenticatorUserId);
        } elseif ($this->getCreateNewUsers(true) === true) {
            $user = $this->createUserWithRoles($this->getWorkbench(), $authenticatedToken, $this->getNewUserData($authenticatedToken->getAccessToken()));
        } else {
            throw new AuthenticationFailedError($this, "Authentication failed, no workbench user '{$authenticatedToken->getUsername()}' exists: either create one manually or enable `create_new_users` in authenticator configuration!", '7AL3J9X');
        }
        
        // Log authentication attempt and save the stable id of the user in the OAuth provider
        $this->logSuccessfulAuthentication($user, $authenticatedToken->getUsername(), null, $authenticatorUserId);
        
        // If the username of the workbench user is different from that in the authentication provider
        // (e.g. because of `username_replace_characters`), recreate the workbench auth token using
        // the same OAuth2 token, but a different username
        if ($authenticatedToken->getUsername() !== $user->getUsername()) {
            $authenticatedToken = new OAuth2AuthenticatedToken($user->getUsername(), $authenticatedToken->getAccessToken(), $authenticatedToken->getFacade());
        }
        
        // Store the authenticated token
        $this->authenticatedToken = $authenticatedToken;
        $this->storeToken($authenticatedToken->getAccessToken());
        
        // Share it with an OAuth2 connection if required
        if ($this->isSharingTokenWithConnections()) {
            foreach ($this->getShareTokenWithConnections() as $connection) {
                $connection->authenticate($authenticatedToken, true, $user, true);
            }
        }
        
        // Sync user roles
        // This MUST be done AFTER sharing the token because the connection may already require it:
        // e.g. to read roles from Azure, we need to share the SSO token with the connection first.
        $this->syncUserRoles($user, $authenticatedToken);
        
        return $authenticatedToken;
    }
    
    /**
     * Returns the stable id of the user in the OAuth provider or NULL if it is not known.
     * 
     * This is the id of the resource owner: e.g. `sub` in OpenID Connect or `oid` in Microsoft Entra ID.
     * Unlike the username, this id stays the same if the user gets renamed.
     *
     * If the id cannot be read, the login still works - the error is only logged.
     * 
     * @param AccessTokenInterface $oauthToken
     * @return string|NULL
     */
    protected function getAuthenticatorUserId(AccessTokenInterface $oauthToken) : ?string
    {
        try {
            $id = $this->getOAuthProvider()->getResourceOwner($oauthToken)->getId();
        } catch (\Throwable $e) {
            $warning = new AuthenticatorUserIdNotReadableWarning($this, 'Cannot read the external user id of the OAuth resource owner in authenticator "' . $this->getName() . '": ' . $e->getMessage(), null, $e);
            $this->getWorkbench()->getLogger()->logException($warning, LoggerInterface::WARNING);
            return null;
        }
        if ($id === null || $id === '') {
            return null;
        }
        return (string) $id;
    }
    
    /**
     * Returns an array of attribute values for the object `exface.Core.USER` that can be set from
     * the given token.
     * 
     * Override this method to implement ways to get `FIRST_NAME`, `LAST_NAME`, `EMAIL` etc. from
     * the OAuth resource owner details.
     * 
     * @param AccessTokenInterface $token
     * @return array
     */
    protected function getNewUserData(AccessTokenInterface $token) : array
    {
        return [];        
    }

    /**
     * 
     * {@inheritDoc}
     * @see \exface\Core\CommonLogic\Security\Authenticators\AbstractAuthenticator::getNameDefault()
     */
    protected function getNameDefault(): string
    {
        return 'OAuth2';
    }

    /**
     * 
     * {@inheritDoc}
     * @see \exface\Core\Interfaces\Security\AuthenticatorInterface::isAuthenticated()
     */
    public function isAuthenticated(AuthenticationTokenInterface $token): bool
    {
        return $token === $this->authenticatedToken; 
    }

    /**
     * 
     * {@inheritDoc}
     * @see \exface\Core\Interfaces\Security\AuthenticatorInterface::isSupported()
     */
    public function isSupported(AuthenticationTokenInterface $token): bool
    {
        return ((($token instanceof OAuth2RequestToken) && $token->getOAuthProviderHash() === $this->getOAuthProviderHash()) || $token instanceof OAuth2AuthenticatedToken) && $this->isSupportedFacade($token);
    }
    
    /**
     * {@inheritDoc}
     * @see OAuth2Trait::getTokenStored()
     */
    protected function getTokenStored(): ?AccessTokenInterface
    {
        $encrypted = $this->getWorkbench()->getContext()->getScopeSession()->getVariable('token', $this->getId());
        if ($encrypted) {
            try {
                $serialized = EncryptedDataType::decrypt(EncryptedDataType::getSecret($this->getWorkbench()), $encrypted);
                $array = json_decode($serialized, true);
                return new AccessToken($array);
            } catch (\Throwable $e) {
                $this->getWorkbench()->getLogger()->logException($e);
                return null;
            }
        } else {
            return null;
        }
    }

    /**
     * {@inheritDoc}
     * @see OAuth2Trait::getRefreshToken()
     */
    protected function getRefreshToken(AccessTokenInterface $authenticatedToken): ?string
    {
        $encrypted = $this->getWorkbench()->getContext()->getScopeSession()->getVariable('refresh', $this->getId());
        try {
            $decrypted = EncryptedDataType::decrypt(EncryptedDataType::getSecret($this->getWorkbench()), $encrypted);
            return ($decrypted ? $decrypted : $authenticatedToken->getRefreshToken());
        } catch (\Throwable $e) {
            return null;
        }
    }
    
    /**
     * {@inheritDoc}
     * @see OAuth2Trait::storeToken()
     */
    protected function storeToken(AccessTokenInterface $token) : OAuth2Authenticator
    {
        $session = $this->getWorkbench()->getContext()->getScopeSession();
        $serialized = json_encode($token->jsonSerialize());
        $encrypted = EncryptedDataType::encrypt(EncryptedDataType::getSecret($this->getWorkbench()), $serialized);
        $session->setVariable('token', $encrypted, $this->getId());
        
        if ($token->getRefreshToken()) {
            $encryptedRefresh = EncryptedDataType::encrypt(EncryptedDataType::getSecret($this->getWorkbench()), $token->getRefreshToken());
            $session->setVariable('refresh', $encryptedRefresh, $this->getId());
        }
        return $this;
    }
    
    /**
     * {@inheritDoc}
     * @see OAuth2Trait::getAuthProvider()
     */
    protected function getAuthProvider() : AuthenticationProviderInterface
    {
        return $this;
    }
    
    /**
     * 
     * {@inheritDoc}
     * @see \exface\Core\CommonLogic\Security\Authenticators\AbstractAuthenticator::getTokenLifetime()
     */
    public function getTokenLifetime(AuthenticationTokenInterface $token) : ?int
    {
        $userDefinedLifetime = parent::getTokenLifetime($token);
        if ($userDefinedLifetime !== null) {
            return $userDefinedLifetime;
        }
        if ($token instanceof OAuth2AuthenticatedToken) {
            if ($expires = $token->getAccessToken()->getExpires()) {
                $lifetime = $expires - time();
                return max([$lifetime, 0]);
            }
        }
        return null;
    }
    
    /**
     * Splits a give full name into first and last names.
     * 
     * Returns an array of the form [firstname, lastname].
     * 
     * @param string $fullName
     * @return string[]
     */
    protected function explodeName(string $fullName) : array
    {
        $firstName = '';
        $lastName = '';
        
        if (strpos($fullName, ', ')) {
            $lastName = StringDataType::substringBefore($fullName, ', ');
            $firstName = StringDataType::substringAfter($fullName, ', ');
        } else {
            $names = explode(' ', $fullName);
            if (count($names) === 2) {
                $firstName = $names[0];
                $lastName = $names[1];
            } else {
                $lastName = array_pop($names);
                $middleName = array_pop($names);
                $firstName = implode(' ', $names);
                switch (true) {
                    // Max M. Mustermann
                    case strlen($middleName) === 2 && substr($middleName, 1) === '.':
                        $firstName .= ' ' . $middleName;
                        break;
                        // Max Mustermann Jr
                    case strlen($lastName) <= 2:
                        $lastName = $middleName . ' ' . $lastName;
                        break;
                    default:
                        $firstName .= ' ' . $middleName;
                        break;
                }
            }
        }
        
        return [
            trim($firstName),
            trim($lastName)
        ];
    }
    
    /**
     * 
     * @return DataConnectionInterface[]
     */
    protected function getShareTokenWithConnections() : array
    {
        $connections = [];
        foreach ($this->saveTokenToConnectionsSelectors as $selectorString) {
            $connections[] = DataConnectionFactory::createFromModel($this->getWorkbench(), $selectorString);
        }
        return $connections;
    }
    
    /**
     * 
     * @return bool
     */
    protected function isSharingTokenWithConnections() : bool
    {
        return ! empty($this->saveTokenToConnectionsSelectors);
    }
    
    /**
     * List of data connection aliases or UIDs to share the OAuth2 token with after authentication
     * 
     * @uxon-property share_token_with_connections
     * @uxon-type array
     * @uxon-template [""]
     * 
     * @param UxonObject $uxonArray
     * @return OAuth2Authenticator
     */
    protected function setShareTokenWithConnections(UxonObject $uxonArray) : OAuth2Authenticator
    {
        $this->saveTokenToConnectionsSelectors = $uxonArray->toArray();
        return $this;
    }
}