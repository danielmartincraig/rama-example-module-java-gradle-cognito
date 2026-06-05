package com.example.api;

import com.rpl.rama.Depot;
import com.rpl.rama.PState;
import com.rpl.rama.QueryTopologyClient;
import com.rpl.rama.cluster.ClusterManagerBase;
import com.example.modules.Core;
import com.example.data.ContactQueryResult;
import com.example.data.Contact;
import com.example.data.AddContact;
import com.example.api.pojos.PostContact;

import java.util.concurrent.CompletableFuture;
import java.util.List;
import java.util.Map;

public class ApiManager {
    public static final String CORE_MODULE_NAME = Core.class.getName();

    private final Depot contactDepot;

    private final PState contactsByName;
    private final PState contactsByNumber;

    private final QueryTopologyClient<ContactQueryResult> getContactsByName;
    private final QueryTopologyClient<ContactQueryResult> getContactsByNumber;

    public ApiManager(ClusterManagerBase cluster) {
        contactDepot = cluster.clusterDepot(CORE_MODULE_NAME, "*contactDepot");
 
        contactsByName = cluster.clusterPState(CORE_MODULE_NAME, "$$contactsByName");
        contactsByNumber = cluster.clusterPState(CORE_MODULE_NAME, "$$contactsByNumber");

        getContactsByName = cluster.clusterQuery(CORE_MODULE_NAME, "getContactsByName");
        getContactsByNumber = cluster.clusterQuery(CORE_MODULE_NAME, "getContactsByNumber");
 
    }

    public CompletableFuture<ContactQueryResult> getContactsByName(String contactName) {
        return getContactsByName.invokeAsync(contactName);
    }

    public CompletableFuture<ContactQueryResult> getContactsByNumber(String phoneNumber) {
        return getContactsByNumber.invokeAsync(phoneNumber);
    }

    public CompletableFuture<Map<String, Object>> postContact(PostContact params, String remoteUrl) {
        Contact contact = new Contact(params.contactName, params.phoneNumber);
        AddContact addContact = new AddContact(contact);
        return contactDepot.appendAsync(addContact);
    }
}
