package com.example.api;

import java.util.List;

import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.WebSession;
import org.springframework.http.MediaType;

import com.example.api.pojos.GetContact;
import com.example.api.pojos.PostContact;

import reactor.core.publisher.Mono;

@RestController
@CrossOrigin(exposedHeaders = {"Link"})
public class ApiController {
    public static ApiManager manager;
    
    @GetMapping("/api/v1/contactsByName")
    public Mono<List<GetContact>> getContactsByName(WebSession session) {
        return Mono.fromFuture(manager.getContactsByName("temporary")).map(ApiHelpers::createGetContacts);
    }

    @GetMapping("/api/v1/contactsByNumber")
    public Mono<List<GetContact>> getContactsByNumber(WebSession session) {
        return Mono.fromFuture(manager.getContactsByNumber("temporary")).map(ApiHelpers::createGetContacts);
    }

    @PostMapping(value = "/api/v1/newContact", consumes = MediaType.APPLICATION_JSON_VALUE)
    public Mono<GetContact> postNewContact(WebSession session, @RequestBody(required = true) PostContact params) {
        return Mono.fromFuture(manager.postContact(params, null))
            .thenReturn(new GetContact(params.contactName, params.phoneNumber));
    }
    
}
