package org.phoenix13.auth25.controller;

import org.phoenix13.auth25.exceptions.InvalidCredentialException;
import org.phoenix13.auth25.exceptions.UserExistException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
public class GlobalExceptionHandler {

    @ExceptionHandler(UserExistException.class)
    public ProblemDetail handleUserExists(UserExistException e) {
        return ProblemDetail.forStatusAndDetail(HttpStatus.CONFLICT, e.getMessage());
    }

    @ExceptionHandler(InvalidCredentialException.class)
    public ProblemDetail handleInvalidCredentials(InvalidCredentialException e) {
        return ProblemDetail.forStatusAndDetail(HttpStatus.UNAUTHORIZED, e.getMessage());
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ProblemDetail handleValidation(MethodArgumentNotValidException e) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, "Invalid request");
        e.getBindingResult().getFieldErrors()
                .forEach(err -> problem.setProperty(err.getField(), err.getDefaultMessage()));
        return problem;
    }
}
