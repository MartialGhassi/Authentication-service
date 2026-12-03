package com.innowise.academy.authenticationservice.exception;

import com.innowise.academy.authenticationservice.model.dto.ErrorResponse;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.http.HttpServletRequest;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.reactive.function.client.WebClientResponseException;

/**
 * Translates exceptions thrown by the controllers into {@link ErrorResponse} bodies
 * with the matching HTTP status.
 *
 * <p>Security errors never reveal why a login or a token was rejected beyond a short
 * generic message.
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    private static final String USERNAME_CONSTRAINT = "uk_credentials_username";
    private static final String INVALID_CREDENTIALS = "Invalid username or password";
    private static final String TOKEN_EXPIRED = "Token has expired";
    private static final String TOKEN_INVALID = "Invalid token";
    private static final String ACCESS_DENIED = "Access denied";
    private static final String USERNAME_TAKEN = "Username already exists";
    private static final String DATA_CONFLICT = "Data conflict";
    private static final String VALIDATION_FAILED = "Validation failed";
    private static final String MALFORMED_REQUEST = "Malformed or missing request body";
    private static final String USER_SERVICE_UNAVAILABLE = "User Service is unavailable";
    private static final String INTERNAL_ERROR = "Internal server error";

    /**
     * Handles a registration with a username that is already taken.
     *
     * @param ex      the exception
     * @param request the current request
     * @return a 409 error response
     */
    @ExceptionHandler(UsernameAlreadyExistsException.class)
    public ResponseEntity<ErrorResponse> handleUsernameAlreadyExists(
            UsernameAlreadyExistsException ex, HttpServletRequest request) {
        return buildResponse(HttpStatus.CONFLICT, ex.getMessage(), request, Map.of());
    }

    /**
     * Handles a database constraint violation, e.g. two parallel registrations with the
     * same username that both passed the existence check.
     *
     * @param ex      the exception
     * @param request the current request
     * @return a 409 error response
     */
    @ExceptionHandler(DataIntegrityViolationException.class)
    public ResponseEntity<ErrorResponse> handleDataIntegrityViolation(
            DataIntegrityViolationException ex, HttpServletRequest request) {
        String cause = String.valueOf(ex.getMostSpecificCause().getMessage());
        String message;
        if (cause.contains(USERNAME_CONSTRAINT)) {
            message = USERNAME_TAKEN;
        } else {
            log.warn("Data integrity violation on {}: {}", sanitizeForLog(request.getRequestURI()),
                    sanitizeForLog(cause));
            message = DATA_CONFLICT;
        }
        return buildResponse(HttpStatus.CONFLICT, message, request, Map.of());
    }

    /**
     * Handles failed authentication, e.g. a {@code BadCredentialsException} on login.
     *
     * @param ex      the exception
     * @param request the current request
     * @return a 401 error response
     */
    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<ErrorResponse> handleAuthentication(AuthenticationException ex,
                                                              HttpServletRequest request) {
        return buildResponse(HttpStatus.UNAUTHORIZED, INVALID_CREDENTIALS, request, Map.of());
    }

    /**
     * Handles an expired token.
     *
     * @param ex      the exception
     * @param request the current request
     * @return a 401 error response
     */
    @ExceptionHandler(ExpiredJwtException.class)
    public ResponseEntity<ErrorResponse> handleExpiredToken(ExpiredJwtException ex,
                                                            HttpServletRequest request) {
        return buildResponse(HttpStatus.UNAUTHORIZED, TOKEN_EXPIRED, request, Map.of());
    }

    /**
     * Handles a malformed token, a token with an invalid signature, or a token that
     * cannot be used for the requested operation.
     *
     * @param ex      the exception
     * @param request the current request
     * @return a 401 error response
     */
    @ExceptionHandler({JwtException.class, InvalidTokenException.class})
    public ResponseEntity<ErrorResponse> handleInvalidToken(RuntimeException ex,
                                                            HttpServletRequest request) {
        return buildResponse(HttpStatus.UNAUTHORIZED, TOKEN_INVALID, request, Map.of());
    }

    /**
     * Handles an authenticated caller without the required permission.
     *
     * @param ex      the exception
     * @param request the current request
     * @return a 403 error response
     */
    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<ErrorResponse> handleAccessDenied(AccessDeniedException ex,
                                                            HttpServletRequest request) {
        return buildResponse(HttpStatus.FORBIDDEN, ACCESS_DENIED, request, Map.of());
    }

    /**
     * Handles a failed call to the User Service.
     *
     * <p>A client error returned by the User Service (e.g. 409 email already exists,
     * 400 invalid profile) is passed on with its status and message. Any other failure
     * (connection refused, 5xx) becomes a 503.
     *
     * @param ex      the exception
     * @param request the current request
     * @return the User Service client error, otherwise a 503 error response
     */
    @ExceptionHandler(UserServiceException.class)
    public ResponseEntity<ErrorResponse> handleUserService(UserServiceException ex,
                                                           HttpServletRequest request) {
        if (ex.getCause() instanceof WebClientResponseException remote
                && remote.getStatusCode().is4xxClientError()) {
            HttpStatus status = HttpStatus.valueOf(remote.getStatusCode().value());
            ErrorResponse remoteBody = readRemoteBody(remote);
            String message = remoteBody != null ? remoteBody.message() : status.getReasonPhrase();
            Map<String, String> fieldErrors = remoteBody != null && remoteBody.fieldErrors() != null
                    ? remoteBody.fieldErrors()
                    : Map.of();
            return buildResponse(status, message, request, fieldErrors);
        }
        log.error("User Service call failed on {}", sanitizeForLog(request.getRequestURI()), ex);
        return buildResponse(HttpStatus.SERVICE_UNAVAILABLE, USER_SERVICE_UNAVAILABLE, request,
                Map.of());
    }

    /**
     * Handles a request body that fails bean validation.
     *
     * @param ex      the exception
     * @param request the current request
     * @return a 400 error response listing the invalid fields
     */
    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ErrorResponse> handleValidation(MethodArgumentNotValidException ex,
                                                          HttpServletRequest request) {
        Map<String, String> fieldErrors = new LinkedHashMap<>();
        for (FieldError fieldError : ex.getBindingResult().getFieldErrors()) {
            fieldErrors.putIfAbsent(fieldError.getField(), fieldError.getDefaultMessage());
        }
        return buildResponse(HttpStatus.BAD_REQUEST, VALIDATION_FAILED, request, fieldErrors);
    }

    /**
     * Handles a missing or malformed JSON request body.
     *
     * @param ex      the exception
     * @param request the current request
     * @return a 400 error response
     */
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<ErrorResponse> handleNotReadable(HttpMessageNotReadableException ex,
                                                           HttpServletRequest request) {
        return buildResponse(HttpStatus.BAD_REQUEST, MALFORMED_REQUEST, request, Map.of());
    }

    /**
     * Handles every remaining exception. Spring MVC client errors (e.g. 405 unsupported
     * method, 415 unsupported media type) keep their own status; anything else is logged
     * and reported as 500 without exposing internal details.
     *
     * @param ex      the exception
     * @param request the current request
     * @return the framework's status for Spring MVC errors, otherwise a 500 error response
     */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<ErrorResponse> handleUnexpected(Exception ex,
                                                          HttpServletRequest request) {
        if (ex instanceof org.springframework.web.ErrorResponse springError) {
            HttpStatus status = HttpStatus.resolve(springError.getStatusCode().value());
            if (status != null && status.is4xxClientError()) {
                return buildResponse(status, springError.getBody().getDetail(), request, Map.of());
            }
        }
        log.error("Unexpected error on {}", sanitizeForLog(request.getRequestURI()), ex);
        return buildResponse(HttpStatus.INTERNAL_SERVER_ERROR, INTERNAL_ERROR, request, Map.of());
    }

    private static ErrorResponse readRemoteBody(WebClientResponseException remote) {
        try {
            return remote.getResponseBodyAs(ErrorResponse.class);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private ResponseEntity<ErrorResponse> buildResponse(HttpStatus status, String message,
                                                        HttpServletRequest request,
                                                        Map<String, String> fieldErrors) {
        ErrorResponse body = new ErrorResponse(
                LocalDateTime.now(),
                status.value(),
                status.getReasonPhrase(),
                message,
                request.getRequestURI(),
                fieldErrors
        );
        return ResponseEntity.status(status).body(body);
    }

    private static String sanitizeForLog(String value) {
        return value.replaceAll("[\r\n]", "_");
    }
}
